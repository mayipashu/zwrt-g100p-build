# MT7993 Wi-Fi 7 WOE 硬件卸载、节电（PS）与 MLO 架构解析

本文档深入解析中兴 `ZX279133` + 联发科 `MT7993`（`BE3600-7976C`）平台上 **WOE/TCF 硬件直通卸载** 在终端节电（Power-Save, PS）与 **Wi-Fi 7 MLO（Multi-Link Operation）** 场景下的两类核心难题的硬件级根因与全栈解决架构，涉及 `npu.ko`、`mac80211`、`mt76/mt7996e` 及 `hostapd` 四个层次的协同改造。

---

## 1. 为什么 WOE 硬件直通会遇到节电丢包与唤醒乱序？

在 `ZX279133` + `MT7993` 上，高吞吐下行走 **NPU -> WOE/TCF -> MT7993 WFDMA** 硬件直通路径以卸载双核 A53 CPU；但当手机/笔记本进入 Wi-Fi 802.11 节电休眠（PS）时，硬件数据面与软件协议栈之间存在两个结构性鸿沟：

1. **MT7993 LMAC/PLE 的逐 STA 暂停信号无法反压到 ZX279133 TCF 队列**：
   - ZTE WOE/TCF 硬件仅感知全局 DMAD 环水位（100/200 水印）和逐频段 Token 压力，并不感知 `MT7993` PLE/LMAC 中单个 `WCID` 的休眠暂停状态。
   - 若放任 WOE 硬件继续把发往休眠 STA 的下行帧灌入 `MT7993` WFDMA，单台休眠设备即可占满 `PLE`/Token 池，导致正常在线终端出现头阻塞（Head-of-Line Blocking），或被 `MT7993` 硬件直接丢弃（`TX_FREE` `no_try`）。
2. **CPU DMAD 与 TCF/WOE 共享同一个 Wi-Fi DMAD 环且缺少跨入口顺序屏障**：
   - 当 STA 休眠时，`754` / `220` 将该 STA 的下行流切回 CPU（经 IDM Q11 -> `mac80211` -> `mt76` -> WOE CPU_DMAD 入口）暂存；
   - STA 唤醒瞬间若草率切回 WOE 硬件直通，同时又向空口突发释放 `mac80211` 积压帧，会产生双重故障：
     - **唤醒丢包（`no_try`）**：唤醒瞬间在途帧远超 `MT7993` PLE 单 STA 缓冲承受上限，触发硬件主动放弃发送；
     - **唤醒乱序**：新的 WOE/TCF 直通帧越过尚未从 IDM Q11 / `mac80211` / CPU_DMAD 排空的旧 FIFO 尾部，抢先进入空口，导致 TCP/UDP 严重乱序与吞吐骤降；
     - **低频/高并发下的 IDM 静默丢包**：默认 `ZX279133_RED_IDM_IN_SHARE_MAX` 过紧（`0x500`）且 `eth->napi` 与 `mt7996e` WFDMA/tx_worker 挤在同一个 CPU1 上，在长休眠高突发回灌时导致 IDM 入队被 BMU/RED 静默丢弃。

---

## 2. 全栈四层协同架构（PS 零丢包、零乱序、保千兆级卸载）

核心设计原则：**绝不禁用 WOE、绝不锁死 CPU 高频、绝不把全量流量强拉回 CPU、绝不永久篡改全局 AQL**；而是将 **“STA 唤醒事件”** 与 **“唤醒排空阶段逐 STA 完成驱动的在途窗口”** 解耦，并通过单调 epoch 屏障完成平滑无乱序回切。

```mermaid
flowchart TD
    subgraph FW["1. MT7993 固件 & mt7996e (220/225..231)"]
        PSSYNC["UNI PS_SYNC 逐链路事件 + RX PM 快速门控"]
        ALLSTA["ALL_STA 速率刷新 (230: 消除 WOE 绕过导致的陈旧低速率)"]
        WIN["per-STA host_inflight 完成驱动窗口 (231: ps_inflight_limit + 32 帧迟滞)"]
    end

    subgraph MAC["2. mac80211 隔离缓冲层 (381..385)"]
        HOLD["ieee80211_sta_ps_hold 私有每-TID FIFO (383: 移出共享 FQ，不触发 CoDel/不挤占其他终端)"]
        PROBE["ieee80211_sta_ps_wake_state (385: 解耦唤醒 TXS 速率探测与 ps_aql_limit + critical_pressure)"]
    end

    subgraph NPU["3. ZX279133 NPU / WOE / TCF (754/763/764)"]
        TCF["18 MiB 私有 TCF 描述符池 & 逐 STA TCF 队列 (763: 0x95000000)"]
        PUNT["休眠期逐 STA 精准上送至 IDM Q11 (754)"]
        BARRIER["单调完成屏障 epoch (764: zte_wifi_idm_q11_epoch + zte_woe_cpu_dmad_epoch)"]
        CPU0["CPU0/CPU1 中断核隔离 + IDM RED 共享阈值放宽 0x500->0x0c00 (764)"]
    end

    PSSYNC -->|"休眠"| PUNT
    PUNT --> CPU0
    CPU0 --> HOLD
    PSSYNC -->|"唤醒"| PROBE
    HOLD --> WIN
    WIN -->|"TX_FREE 逐帧回执驱动排空"| ALLSTA
    WIN -->|"FIFO 排空 + 单调 epoch 跨越"| BARRIER
    BARRIER -->|"无乱序切回硬件直通"| TCF
```

### 2.1 状态机：休眠上送 -> 完成驱动排空 -> 单调屏障回切

```mermaid
stateDiagram-v2
    [*] --> WOE_DIRECT: 稳态硬件直通 (NPU -> TCF -> MT7993)
    WOE_DIRECT --> PS_SLEEP_HOLD: 收到 PS_SYNC(asleep) / 切 IDM Q11 上送 + 开启 ps_hold
    PS_SLEEP_HOLD --> WAKE_DRAIN: 收到 PS_SYNC(awake) / 开启 wake_state + ps_inflight_limit 窗口
    WAKE_DRAIN --> PS_SLEEP_HOLD: 排空未完成即再次休眠 / 立即恢复休眠预算
    WAKE_DRAIN --> HANDOFF_BARRIER: 私有 FIFO 排空且无新积压 / 记录 IDM Q11 & CPU_DMAD epoch
    HANDOFF_BARRIER --> WOE_DIRECT: Q11 与 CPU_DMAD 单调完成跨越屏障 / 切回 WOE 硬件直通
```

### 2.2 四层关键补丁职责拆解

| 层次 | 核心补丁 | 解决的具体机制 |
| :--- | :--- | :--- |
| **NPU / WOE / TCF** | `target/linux/zte/patches-7.3/754-net-zx279133-mld-ps-idm.patch` | 按 STA 维度将休眠终端的下行流切换上送至 CPU（IDM Q11），不影响同频段其他在线终端的 WOE 直通。 |
| **NPU / TCF 队列** | `target/linux/zte/patches-7.3/763-net-zx279133-g100s-tcf-queues.patch` + DTS `woe_tcf_reserved` (`0x95000000`, 18 MiB，512M 变体) | 建立 G100S 私有 TCF 描述符池与逐 STA TCF 队列映射，并在 SMMU0 写入后回读校验路由位与有效位。 |
| **NPU 屏障与核隔离** | `target/linux/zte/patches-7.3/764-net-zx279133-ps-handoff-barrier-and-idm-headroom.patch` | 1. 导出 `zte_wifi_idm_q11_epoch()` 与 `zte_woe_cpu_dmad_epoch()` 单调计数，支持多 STA 并发下无活锁的回切顺序屏障；<br>2. 在 ZX279133 上将 `eth->irqs[2]` / `eth->irqs[4]`（含 IDM Q11 的 `eth->napi`）绑定到 **CPU0**，与运行在 **CPU1** 的 `mt7996e` PCIe/WFDMA NAPI 和 `mt76 tx_worker` 彻底分核，消除三方争抢；<br>3. 将 `ZX279133_RED_IDM_IN_SHARE_MAX`（`0x20344`）从 `0x500` 放宽至 `0x0c00`（3072），超过 2048 深的 Q11 环同时为 PON/OMCI 与 WOE 保留 `>=2048/5120` BMU 缓冲。 |
| **mac80211 隔离队列** | `package/kernel/mac80211/patches/subsys/381..385-*` | `383` 为休眠 STA 提供独立于共享 FQ 的私有 per-TID FIFO（`ieee80211_sta_ps_hold`），防止休眠积压把其他正常客户端挤出 FQ 或误触发 CoDel；`384`/`385` 通过 `ieee80211_sta_ps_wake_state()` 解耦唤醒期限频真实 TXS 速率探测与 `ps_aql_limit`，并暴露 `critical_pressure`（`>=7/8` 预算或低内存）防止过早逃逸切回。 |
| **mt76 完成驱动排空** | `package/kernel/mt76/woe/patches/219..231-*` | `220`/`225..228` 准确解析 `MT7993` v7 `TX_FREE` 原因码与 `UNI PS_SYNC` 帧尾格式；`230` 通过 `ALL_STA` 恢复被 WOE 绕过导致的陈旧低速率估算；`231` 在 `mt76_tx_accounting_wcid()`（`def_wcid`，MLO 安全）上用 `MT_TX_CB_HOST_INFLIGHT` 精确跟踪每 STA `host_inflight`，在唤醒排空阶段以 `ps_inflight_limit` + `MT76_PS_DRAIN_HYST=32` 迟滞逐帧流控（不钉死其他 STA 的 DRR），同时收紧单次 `woe_budget`（256 -> 64）避免单次发布压爆 PLE。 |

---

## 3. Wi-Fi 7 MLO 非对称休眠塌陷（6 Mbps 问题）与 `232` 架构修复

### 3.1 现象与硬件级根因

在双频 Wi-Fi 7 MLO（2.4 GHz + 5 GHz 组成同一 AP MLD）下，手机/笔记本等终端极常采用 **非对称链路节电（Asymmetric Per-Link PS）**：例如 **2.4 GHz 主建链（setup link / `def_wcid`）进入休眠（PS=1），而 5 GHz 辅链保持完全唤醒（PS=0）承载高速数据**。

在旧版 `mt76`/`mt7996e` 逻辑中，这会引发三重连锁反应：
1. **单链路 PS 标志污染整个 MLO 站点调度**：`MT_WCID_FLAG_PS` 落在 `def_wcid` 上后，`mt76_txq_schedule` 误以为整个 STA 都在休眠，把共享的 `sta->txq[]` 节流成 **每 RTT 仅发 1 帧**，并且每次 TX 完成都重新唤醒全部 TXQ，导致 5 GHz 吞吐直接塌陷到 **~6 Mbps**。
2. **TX 链路选择未避开休眠链路**：未明确指定 `IEEE80211_TX_CTRL_MLO_LINK` 的单播数据帧仍可能被分派到已休眠的 2.4 GHz 链路，触发固件 PS 丢弃或回弹。
3. **跨频段能力误继承**：`hostapd` 在 2.4 GHz MLO 伙伴链路上错误继承了 5 GHz VHT 能力（已由 `package/network/services/hostapd/patches/805-mld-assoc-vht-noninherit.patch` 阻断）。

### 3.2 `232` 核心设计（`package/kernel/mt76/woe/patches/232-mt76-mt7996-mlo-asymmetric-ps-and-link-select.patch`）

```mermaid
flowchart LR
    subgraph Links["MLO 终端双链路实时状态"]
        L24["2.4 GHz Setup Link (wcid_2g: PS=1 休眠)"]
        L5["5 GHz Link (wcid_5g: PS=0 唤醒)"]
    end

    L24 --> AGG["def_wcid 聚合判定: 任一有效链路唤醒 => 置位 MT_WCID_FLAG_MLO_AWAKE"]
    L5 --> AGG

    AGG -->|"MT_WCID_FLAG_MLO_AWAKE == 1"| SCHED["mt76_wcid_ps_throttled() 返回 false (放行正常 A-MPDU 聚合调度)"]
    SCHED --> PICK["TX 链路选择: 避开休眠链路; 双链均唤醒时 TID 0 / 偶数 TID 优先 5 GHz (MT_BAND1)"]
    PICK -->|"保留控制帧原链路"| CTRL["EAPOL / QoS Null / 显式 IEEE80211_TX_CTRL_MLO_LINK 不被改写"]
    PICK -->|"高速单播数据"| AIR5["5 GHz 160MHz 4096-QAM 满速通道 + ALL_STA 速率刷新"]
```

核心机制总结：
- **逐链路 `MT_WCID_FLAG_PS` + 站点级 `MT_WCID_FLAG_MLO_AWAKE` 分离**：`MT_WCID_FLAG_PS` 严格保持为每链路独立状态，同时在 `def_wcid` 上维护站点级 `MT_WCID_FLAG_MLO_AWAKE`。只要 MLO 终端仍有任意活跃链路处于唤醒态，`mt76_wcid_ps_throttled()` 即返回 `false`，且完成回调不再对全部 TXQ 做无意义的逐包重调度。
- **智能 TX 链路引导**：自动将 MLO 单播数据帧绕开处于休眠态的链路；当 2.4 GHz 与 5 GHz 同时唤醒时，TID 0 与偶数 TID 优先调度至 5 GHz（`MT_BAND1`）；同时严格放行 EAPOL、QoS Null 以及显式携带 `IEEE80211_TX_CTRL_MLO_LINK` 的管理/控制帧。
- **5 GHz MLO 建链的 RX-PM 与速率刷新**：允许已绑定的 5 GHz MLO 建链使用逐链路 RX PM 快速门控与 `ALL_STA` WOE 数据速率刷新，而不强行开启 MLD 级 `ps_hold` / `ps_aql_limit`。
- **MLO 硬件卸载安全门控（`214..218` + `744..753`）**：在 `STA_REC` 响应确认与 PTK0 密钥就绪前推迟 MLO 单播 WOE 准入，并在信道切换或拓扑变更前成对撤销双频 AP 硬件出向绑定，避免残留 WCID 转发黑洞。

---

## 4. 信道规划与苹果 AWDL 兼容性建议

在实际使用苹果设备（iPhone / iPad / Mac）连接 `MT7993` 5 GHz（含 160 MHz / MLO）时：
- **Apple AWDL（AirDrop / 隔空投送 / 随航 / 通用控制）社交信道机制**：苹果设备在 CN 区域会周期性离信道跳转至 **5 GHz 信道 149**（美规/部分区域为 **信道 44**）执行 AWDL 发现与点对点突发传输。
- **工程建议**：
  - 在中国大陆（`country=CN`）环境下，若网络中有大量苹果设备且关注低抖动/低延迟游戏或稳定 MLO 表现，将 5 GHz 主信道设为 **信道 149**（160 MHz 不跨 DFS 仅支持 80 MHz，若需 160 MHz 则常用 **信道 36/44**），需要知晓：**主信道与 AWDL 社交信道重合时可大幅减少苹果终端周期性离信道休眠（PS）切换**；而选择 160 MHz（如 ch 36/44）时，终端切往 ch 149 会频繁触发短时 PS，此时上述 `763`/`764`/`231`/`232`/`383..385` 的 PS 零丢包与 MLO 非对称节电保护正是保证视频通话/游戏不卡顿的关键防线。

---

## 5. 架构边界与后续演进

- **256 MiB 变体（`G100P-17N3`）差异**：通过 `zx279133-zte-g100s-17n3.dts` 中的 `#ifndef G100_FLASH_256M` 条件编译隔离，`512 MiB` 变体保留 `woe_ddr_reserved`（32 MiB）+ `woe_tcf_reserved`（18 MiB、`zte,g100s-tcf`）；`256 MiB` 变体保留 `woe_ddr_reserved`（32 MiB）以兼顾有限内存与兼容性，同时共享 `mac80211`/`mt76` 全套 PS/MLO 软件保护逻辑。
- **上游 `mt76/tx.c` 变更审慎策略**：对于涉及共享 `mt76/tx.c` 调度热路径的上游补丁（例如高风险的 `mt76_txq_schedule` 改动），均采取隔离延后验证策略，确保已实机验证通过的 `219..232` WOE PS/MLO 零丢包、零乱序基线不被意外回归破坏。
