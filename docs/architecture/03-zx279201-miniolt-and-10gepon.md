# ZX279201 下行 FTTR Mini-OLT 与 10G-EPON 对称（CTC 3.0）架构解析

本文档面向光猫/嵌入式开发者与固件维护者，系统说明 `Heroicus/ZWRT-G100S-17N3` 在两个核心光传输子系统上的工程架构、硬件逆向结论、安全联锁机制及回归验证方法：

1. **下行 PON / FTTR Mini-OLT（ZX279201 + UX3326S）**：在严格保障 1490nm Class B+ 激光安全、不改动设备树与默认开机模块列表、且仓库不包含任何闭源二进制的前提下，实现下行 GPON OLT 物理发光、双寄存器激光联锁、`0x0702` 二层转发数据面与隔离用户态运行。
2. **上行 10G-EPON 对称（XES-PON）与 CTC 3.0 OAM 完整控制面**：补齐 `zte-pon-tools` 与 7.3.8 内核驱动之间的 EPON 控制面能力缺口（`/dev/zte-pon` 控制通道、两阶段 CTC 3.0 版本协商、LOID 认证 `0x05`、9 字节 Triple Churning `0x09`、扩展变量与端口 VLAN `c7/0021`）以及 `G100P-17N6` 板级兼容。

---

## 第一部分：ZX279201 + UX3326S 下行 FTTR Mini-OLT 架构

### 1.1 硬件拓扑与分工

在 ZTE ZXEN G100S-17N3 / G100P-17N3 主板上，主控 SoC `ZX279133` 与伴生芯片 `ZX279201`（芯片 ID `0x201d`，FPP 架构）通过 10GBASE-R 内联链路与 SPI 控制总线互联；下行 FTTR 光口由 `ZX279201` 内部的 GPON OLT MAC/SerDes 驱动板载 `UX3326S` BOSA（1490nm TX / 1310nm RX）：

```mermaid
flowchart LR
    subgraph SOC["ZX279133 主控 SoC"]
        BR["br-lan 网桥"]
        FTTR0["fttr0 数据网口 (0x0702 剥离/封装)"]
        MINIOLT["mini-olt 控制网口 (OMCI/PLOAM)"]
        NPU["NPU / IDM 引擎"]
        I2C1["I2C-1 控制器 (32B FIFO)"]
        SPI["SPI 控制器 (spi-zx279133-ssp)"]
        BR <--> FTTR0
        FTTR0 <--> NPU
        MINIOLT <--> NPU
    end

    subgraph ZX201["ZX279201 伴生芯片 (0x201d FPP)"]
        XMAC0["XMAC0 10GBASE-R 内联口"]
        XMAC3["XMAC3 2.5GBASE-X"]
        OLTMAC["GPON OLT MAC / DTX (0x030400)"]
        SERDES["GPON OLT SerDes (2.5G/1.25G)"]
        GPIO["伴生 GPIO (Pin2 PON_ABS / Pin6 BOB_RST)"]
        XMAC0 <--> XMAC3
        XMAC0 <--> OLTMAC
        OLTMAC <--> SERDES
    end

    subgraph OPT["板载物理接口"]
        PHY["RTL8221B 2.5G RJ45 (LAN1)"]
        BOSA["UX3326S 下行 BOSA (I2C-1 0x60, 1490nm/1310nm)"]
    end

    NPU <== "10GBASE-R 内联链路" ==> XMAC0
    SPI <--> ZX201
    XMAC3 <--> PHY
    SERDES <--> BOSA
    GPIO -. "复位与在位检测" .-> BOSA
    I2C1 <--> BOSA
```

- **控制平面隔离**：`ZX279201` 通过 SPI 暴露 `/dev/peripheral`（仅在运行时激活后按 `0600` 注册）和 sysfs 接口 `/sys/bus/spi/drivers/zx279201/*/fttr_{status,ctrl}`；`UX3326S` 光模块挂载在 `I2C-1` 地址 `0x60`，与上行 PON 光路及 `LAN1` 2.5G 链路完全独立。
- **零侵入设计约束**：不修改设备树（DTB）与 `/etc/modules.d/29-zte-zx279201`，默认固件冷启动时 `fttr_ctrl_en=0`、`tx_disable=1`、`laser_allowed=0`，`/dev/peripheral`、`mini-olt` 与 `fttr0` 均不创建，对不使用 FTTR 下联的用户保持零开销、零发光。

### 1.2 核心硬件发现与双寄存器激光安全联锁（Patch `765`）

实现路径：`target/linux/zte/patches-7.3/765-mfd-zx279201-fttr-laser-reset-and-ioctl-allowlist.patch`

在初期联调中发现：即便清除了 `0x004400 bit 0`（早期 XPP 架构芯片的 TXDisable 寄存器），`UX3326S` 的实测光功率仍长期停留在 `-22.76 dBm / 1.75 mA` 待机底噪。进一步核对 `ZX279201` (`0x201d`, FPP) 寄存器布局后定位到两处根因：

1. **真实硬件 TXDisable 寄存器位于 `0x030400`（`dtx_tx_cfg`）**：
   - `bit 0` = `pondis_soft`（上电默认 `1` 表示关闭激光，`0` 表示允许发光）；
   - `bit 1` = `txen`（TX MAC 使能）；
   - 配套极性寄存器 `0x030065`（`opt_ctrl_cfg`）`bit 2` = `opt_txdis_pol`（`0` 为高有效关闭）。
2. **用户态初始化回调主动关光**：控制面在 `NotifyLineCardInitFinished()` 中会通过 `ctSgwAppPostMsg` Event 3 查询下行光使能标志 `Dnoptenable`；若返回全零，控制面会主动调用 `set_gdtx_tx_cfg_pondis(0, 1)` 将 `0x030400 bit 0` 重新写回 `1`。

为此，内核 `drivers/mfd/zx279201.c` 在 `zx201_miniolt_lock` 互斥锁保护下实现了**双寄存器 Fail-Safe 激光联锁**：

| 寄存器 / 状态 | 地址 / 含义 | 作用与安全策略 |
| --- | --- | --- |
| `ZX201_REG_MINIOLT_TX_DIS` | `0x004400` (`BIT(0)`) | 兼容旧版 XPP 激光关闭位，ioctl 写永久拒绝（仅允许只读） |
| `ZX201_REG_GPON_DTX_TX_CFG` | `0x030400` (`BIT(0)`=`pondis_soft`, `BIT(1)`=`txen`) | ZX279201 FPP 真实 GPON OLT 激光关闭与 TX MAC 控制寄存器 |
| `ZX201_REG_GPON_OPT_CTRL_CFG` | `0x030065` | 光口极性寄存器，通过 `fttr_status` 只读暴露用于诊断 |
| `zx201_laser_allowed` | 内核态布尔锁（默认 `false`） | 仅当 `fttr_ctrl_en=1` 且 `tx_disable=0` 原子清除双寄存器成功时置 `true` |

关键联锁不变量：
- **统一关光原语 `zx201_assert_laser_off_locked()`**：将 `zx201_laser_allowed = false`，并无条件尝试同时置位 `0x004400 bit 0` 与 `0x030400 bit 0`（即使第一个 SPI 写失败也继续执行第二个写，确保最大程度 fail-safe）。
- **全生命周期强制关光**：在 `zx201_probe`、PON SerDes 配置前（`zx201_configure_pon_locked`）、`zx201_disable_pon_locked`、驱动解绑（`zx201_miniolt_cleanup`）、`fttr_ctrl` 写入 `tx_disable=1` / `disable=1` / `bob_reset=1`（先关光再拉低 GPIO 6 200ms 复位 UX3326S），以及 `tx_disable=0` 任一寄存器写入失败回滚时，全部调用 `zx201_assert_laser_off_locked()`。
- **无破坏性 `/dev/peripheral` ioctl 掩码**：控制面在初始化阶段需要对 `0x030400` 写入 `txen=1` 等 MAC 控制位，且每次 SPI ioctl 都会单独 `open/close(/dev/peripheral)`（因此**不可**在 `.release` 中关光）。驱动在 `ZX201_IOC_WRITE` 路径中允许写入 `0x030400`，但在 `!zx201_laser_allowed` 时强制执行 `wval |= BIT(0)`，既不阻断 `txen=1` 等 MAC 初始化，又从硬件层面保证在 `run-miniolt.sh` 显式下发 `tx_disable=0` 前激光绝对无法误发。
- **Fail-Safe 状态回读**：`fttr_status_show` 与 `fttr_ctrl_show` 在 SPI 读取前将 `tx_dis_reg` 和 `dtx_tx_cfg` 预置为 `BIT(0)`，任一 SPI 读失败均安全回退为 `tx_disable=1`，并输出 `dtx_tx_cfg=0x%08x opt_ctrl_cfg=0x%08x laser_allowed=%u`（总输出上限约 419 字节，远小于 `ux3326s_fttr.c` 的 768 字节缓冲区）。
- **严格寄存器白名单**：`zx201_miniolt_reg_allowed()` 仅允许写入 PON、转发表、桥接寄存器（`0x030000..0x030fff`、`0x040000..0x041fff`、`0x050000..0x050fff`）、XMAC0 错误监控及经内核掩码限定的 GPIO6 复位位。顶层 `0x000003/04/07/08` 和 SerDes 均禁止通过 ioctl 写入。

### 1.3 UX3326S 光模块校准门控与 I2C-1 适配

实现路径：`package/zte/zte-pon-tools/src/ux3326s_fttr.c`

- **工厂校准源**：只读挂载并校验 `mtd3`（`parameter tags`）内的 `/bob_ux3326s.bin`（固定 5,744 字节，末尾 4 字节 IEEE CRC32 小端校验），避免写错校准表损坏激光器。
- **精确密排与 FIFO 限速**：按 `UX3326S` 规范执行 10-bit（`84 -> 105 B`、`42 -> 53 B`）与 6-bit（`42 -> 32 B`）MSB-first 连续位打包，发送解锁序列 `0x66 0x99 0x55 0xAA` 后写入 7 页共 500 字节 LUT；受 `ZX279133` I2C 控制器 32 字节硬件 FIFO 限制，读取严格分块 `<= 16 B`，校准写入采用逐字节 1ms 节拍。
- **校准门控**：校准全程保持 `tx_disable=1`；`run-miniolt.sh` 启动控制面前检查 `zte-ponctl fttr-status` 的 `"calibrated":true`，未校准且自动校准失败时直接退出并拒绝开启 1490nm 激光。

### 1.4 内核 `0x0702` 数据面转发与防反射桥接（Patch `766`）

实现路径：`target/linux/zte/patches-7.3/766-net-zx279133-companion-fttr-0702-datapath.patch`

```mermaid
flowchart TB
    subgraph CTRL["控制面通路"]
        OLTBIN["用户态 OLT 控制面"] <--> MINI["mini-olt 网口"]
        MINI -- "TX: 封装 8B 0x0702 头\nmetadata[4]=0x08070000" --> IDMTX["IDM 共享 TX 队列"]
        IDMRX["IDM RX 分发"] -- "RX: 剥离/保留 0x0702 控制帧" --> MINI
    end

    subgraph DATA["用户数据面通路 (fttr0)"]
        BRLAN["br-lan (动态挂接, 零 UCI network 改动)"]
        FTTR["fttr0 网口"]
        MACTBL["4096-Bucket MAC->GEM 学习表\n(16槽线性探测 / 300s老化 / 最旧淘汰)"]
        GEMLIST["fttr_gem_list 活跃 GEM 列表 (1..4095)"]
        BRLAN <--> FTTR
        FTTR -- "单播查表" --> MACTBL
        FTTR -- "广播/未知单播按 GEM 复制\n严格跳过 src_gem 防反射" --> GEMLIST
        FTTR -- "TX: 封装 8B 0x0702 (GEM ID)\n!is_fttr_tx 隔离普通队列" --> IDMTX
        IDMRX -- "RX: 识别 0x0702, 学 SA->GEM\n剥离 8B 头送入 br-lan" --> FTTR
    end
```

关键工程保护点：
- **动态按需注册**：通过 `/sys/devices/platform/soc/19000000.ethernet/companion_miniolt_enable`（`0600`）在运行时创建 `mini-olt` 与 `fttr0`（严格在 `rtnl_lock` 下使用 `register_netdevice()` / `unregister_netdevice()`，不使用 `devm_` 误绑生命周期，由 `zx279133_companion_miniolt_cleanup` 兜底注销）。
- **零配置污染桥接**：`run-miniolt.sh` 使用 `ip link set dev fttr0 master br-lan up` 动态入桥，停止时 `nomaster down`，全程不修改 `/etc/config/network`。
- **共享 TX 拥塞协同与隧道防拦截**：`fttr_ndev` 完整接入 `zx279133_shared_tx_pause` / `resume` / `reclaim` 队列背压；在 `zx279133_idm_rx_try_tun` 中先于 UNI 端口判断检查 `eth->fttr_ndev`，避免 `0x0702` 下行帧被误送隧道快路径；RX 源 MAC 学习直接基于剥离后的 `skb->data + ETH_ALEN` 进行，不依赖未初始化的 `eth_hdr(skb)`。

### 1.5 用户态隔离运行、Freestanding ARM32hf `libctsgw.so` 与 `procd` 隔离

实现路径：`package/zte/zte-miniolt/{Makefile,src/libctsgw.c,files/{run-miniolt.sh,zte-miniolt.init,zte-miniolt-ctl}}`

1. **开源合规的运行期导入（`zte-miniolt-ctl import-oem`）**：
   - 固件镜像与 Git 仓库均**不携带**任何厂商闭源二进制。用户需从本机原厂备份目录执行 `zte-miniolt-ctl import-oem <oem_dir>` 导入 ARM32 hard-float 运行时（含加载器与核心库），工具自动写入 `/etc/sysupgrade.conf` 以实现跨版本升级保留。
   - **BusyBox 无 `od` 兼容**：使用 BusyBox 已编译内置的 `hexdump -v -n 40 -e '1/1 "%02x "'`（无 `hexdump` 时回退 `od`）校验每个文件的 ELF 头：`ELF32` 小端、`e_machine == EM_ARM (0x0028)`、且 `e_flags & 0x0400`（`EF_ARM_ABI_FLOAT_HARD`），拒绝软浮点、截断或符号链接文件，并强制设权 `0700`/`0600`。
2. **零依赖 Freestanding ARM32hf `libctsgw.so` 垫片（`src/libctsgw.c`）**：
   - 使用 `clang --target=armv7a-linux-gnueabihf -marm -mfloat-abi=hard -mfpu=vfpv3-d16 -ffreestanding -fno-builtin -nostdlib -fuse-ld=lld` 构建，内部通过 raw ARM32 EABI `svc #0` 完成 `openat/write/close/mkdirat/unlinkat/renameat` 系统调用与无除法十进制格式化。最终产物仅 **3,680 字节**，`0 DT_NEEDED`、`0 GLIBC_*`、`0` 重定位，仅导出单一符号 `ctSgwAppPostMsg`。
   - **Event 3（`CTSGW_EVENT_BASIC_STATS`）栈布局 ABI 陷阱**：控制面函数 `oltMacGetBasicStatsFromDB()` 将 2 字节 `uint16_t *out_len` 直接紧邻 12 字节 `out_buf[0..11]` 放置在栈上（`[r11-22]` 与 `[r11-20]`）。`libctsgw.c` 使用按字节 `read_u16_le()` / `write_u16_le()` 访问 `out_len`（绝不按 4 字节解引用避免踩坏 `out_buf[0..1]`），按容量写入 `out[0]=0`（`DetectRogueOnu=0`）、`out[1]=1`（`Dnoptenable=1`）、`out[2..11]=0`。
   - **Event 1（`CTSGW_EVENT_GEMPORT_REPORT`）隐私保护**：解析 `{count, gemports[100], sns[100][8]}` 后仅将去重后的活跃 Traffic GEM（`1..4095`）写入 `/sys/class/net/fttr0/fttr_gem_list`，并原子更新仅含在线/总数统计的 `/var/run/zte-miniolt/state.json`，**绝不记录、打印或存储任何原始 ONU SN**。
3. **`procd` `LD_PRELOAD` 与 sysfs `printf` 隔离**：
   - OpenWrt `procd` 开启 `procd_set_param stdout 1`/`stderr 1` 时会向子进程注入 64 位 `LD_PRELOAD=/lib/libsetlbf.so`，一方面导致 32 位 ARMhf 加载器产生 `ELFCLASS64` 告警，另一方面诱发 BusyBox `printf` 写入内核 sysfs 属性返回 `RC=1`。
   - 解决方案：`zte-miniolt.init` 移除 `stdout/stderr` 捕获（监督脚本 `run-miniolt.sh` 统一通过 `logger -t zte-miniolt` 输出到 syslog）；`run-miniolt.sh` 与 `zte-miniolt-ctl` 顶部执行 `unset LD_PRELOAD`；控制面进程通过 `env -u LD_PRELOAD "$OEM_LOADER" --library-path ...` 启动；全部 sysfs 写入统一使用 `echo`。
   - `run-miniolt.sh` 注册 `trap cleanup EXIT INT TERM HUP`，任意异常退出或子进程被 `SIGKILL` 杀掉时均双重重申 `tx_disable=1` 并清空 `fttr_gem_list`。

```mermaid
sequenceDiagram
    participant Procd as procd / zte-miniolt.init
    participant Sup as run-miniolt.sh (unset LD_PRELOAD)
    participant Kern as zx279201.ko (765 联锁)
    participant Cal as zte-ponctl (UX3326S I2C-1)
    participant OLT as ARM32hf 控制面 + libctsgw.so

    Procd->>Sup: 启动监督脚本 (无 libsetlbf.so 注入)
    Sup->>Kern: echo tx_disable=1 / enable=1 -> fttr_ctrl
    Note over Kern: laser_allowed=0, 0x004400 & 0x030400 bit0=1
    Sup->>Cal: 校验 UX3326S calibrated=true (必要时 mtd3 自动校准)
    Sup->>OLT: env -u LD_PRELOAD 启动 (屏蔽 64位 LD_PRELOAD)
    OLT->>Kern: ioctl 初始化 0x030400 (txen=1, 内核掩码维持 bit0=1)
    OLT->>OLT: Event 7 -> state.json; Event 3 -> Dnoptenable=1
    Sup->>Sup: 检测 state.json 就绪并静置 2s
    Sup->>Kern: echo tx_disable=0 -> fttr_ctrl
    Note over Kern: 原子清除 0x004400 & 0x030400 bit0, laser_allowed=1
    Note over Kern: 1490nm Class B+ 激光开启 (+3.52 dBm)
    alt 子进程崩溃或服务停止
        Sup->>Kern: trap 立即写 tx_disable=1 -> fttr_ctrl
        Note over Kern: <2s 内恢复 dtx_tx_cfg bit0=1, 回落 -22.76 dBm
    end
```

### 原生下联 GPON 发现与测距

标准 `gpon` 依次发送三次上行开销和三次扩展突发长度。开销中的 `AA` 是第三类前导码的**图案**，定界符为 `AB 59 83`；扩展长度为测距前 119、上线后 17 字节。[G.984.3 §9.2.3](https://www.itu.int/rec/T-REC-G.984.3-201401-I/en) 已废弃 `0x02`。序列号请求由带 PLOAMu 标志的 BWmap 授权触发：Alloc-ID 254，起止位置 14201–14213（含首尾）。`gpon-sym` 使用原厂对称模式的专用编码，不将其当作标准 GPON 线格式。

ZX279201 通过独立的 `sn_mem_gpon` 写入并回读四项发现或测距窗口，再由 `0x030aca` 单次触发；业务 A/B 表保持不变。两种模式沿用内核 SerDes 配置，`0x030251` 的 `0x7ff` 是接收器字段，不是标准授权号。以上已对照两份原厂驱动反汇编及 [仿真测试](../../package/zte/zte-rs/crates/zwrt-olt/src/mock_ont.rs)，尚待 G100P-17N3 接 H3C HL202-DU-C 实测确认授权、上行突发和 O5 注册。

<a id="downstream-loid"></a>

### 原生下联 OMCI 认证

这是 [`zwrt-olt`](../../package/zte/zte-rs/crates/zwrt-olt/src/daemon.rs) 的下联 GPON / XG(S)-PON 流程，与上联运营商认证、EPON OAM 和原厂兼容服务分开。服务默认关闭。`legacy` 沿用测距后直接开通业务并下发桥接的流程，不读取从光猫凭据。

1. 选择 `loid`、`loid_pw` 或 `accept_any` 后，测距完成进入 `AuthPending`。只给管理 OMCC 分配 GEM、Alloc-ID 和 BWmap 授权，不开放该从光猫的业务通道，也不将其业务 GEM 写入 `fttr_gem_list`。
2. [OMCI 主控](../../package/zte/zte-rs/crates/zwrt-olt/src/omci.rs) 默认先向实例 0 的 CTC 65530（`0xFFFA`）读取 LOID，遇到不支持、错误或超时再试 ITU-T ONU-G 256（`0x0100`）。也可固定协议。读取成功后，密码读取和状态回写只使用同一管理实体，不因凭据不符而更换协议。
3. `loid` 只核对标识，`loid_pw` 还核对密码。`ct_fttr` 预设为 `subGateway` / `0000000000`；`custom` 使用可打印 ASCII，标识、密码分别最多 24、12 字节，尾部补零后逐字节比较。`accept_any` 不核对凭据，但仍探测并回写成功；仅当自动探测的两种实体均明确不支持时，才允许以 `auth_me=none` 接入。超时或畸形响应不等同于不支持。
4. 成功状态（1）获确认或满足上述无实体条件后，才进入 `Authenticated`、放行业务并下发透明桥接。标识错误（2）、密码错误（3）、与其他在线从光猫重复（4）或认证交换失败时，仅拒绝本机。断纤、掉电和重新发现撤销旧授权。GPON 上行 `0x03` 是掉电通知，`0x04` 是空消息；下行测距消息编号不变。

启动脚本从 UCI 生成仅属主可读写的 `/var/run/zwrt-olt/auth.conf`（`0600`），只传递 `--auth-config` 路径；策略改变时受控重启并重新认证，停止时删除文件。管理页仅报告自定义密码是否已设置，状态快照不含密码。上述路径已用 [`mock_ont`](../../package/zte/zte-rs/crates/zwrt-olt/src/mock_ont.rs) 离线验证；中国电信 FTTR 从光猫的实际测距、认证和业务转发仍待实机核验。

### 1.6 Mini-OLT 实机实测数据与验证边界

- **已实机验证项（G100S-17N3，`7.3.8-r8`，默认 AQL `5000/12000`）**：
  - **冷启动安全基线**：`tx_disable=1`、`laser_allowed=0`、`dtx_tx_cfg=0x00000005`（bit 0 = 1），`/dev/peripheral`、`mini-olt`、`fttr0` 均不存在。
  - **UX3326S 校准与 1490nm 真实发光**：`zte-miniolt-ctl calibrate --force` 校验 `mtd3` CRC32 通过并写入 7 页 500 字节；经 `procd` 正常启动（5s 就绪，零崩溃循环，`/etc/config/network` SHA-256 零变动）后，`dtx_tx_cfg=0x00000036`（`pondis_soft=0`, `txen=1`），`UX3326S` DDM 从待机 `-22.76 dBm / 1.75 mA` 跃升至 **`tx_bias_ma = 22.68–22.83 mA`、`tx_power_dbm = +3.52 dBm`（峰值 `+3.63 dBm`，完全符合 ITU-T G.984.2 GPON Class B+ `+1.5..+5.0 dBm` 规范）**，累计 `91,030` 次 SPI 读 + `120,834` 次 SPI 写，`errors = 0`。
  - **物理关光安全测试**：执行 `kill -9` 杀掉控制面子进程后 `<2s` 内 `dtx_tx_cfg` 立即翻转为 `0x00000037`、`laser_allowed=0`、`tx_disable=1`，`UX3326S` 实测光功率立即跌回 `-22.76 dBm / 1.75 mA`；12s 后 `procd` 自动拉起恢复 `+3.63 dBm`；执行 `/etc/init.d/zte-miniolt stop` 立即关光回落至 `-22.76 dBm` 并解绑 `fttr0`。
  - **共存压测**：与上行 XG-PON O5、PPPoE、Wi-Fi 7 MLO/WOE 与 FTTR 漫游同时开启，双向打流 `50,000/50,000` 与 `131,072/131,072` 均 `0` 丢包、`0` `no_try`、`0` 内核告警。
- **诚实测试边界**：
  - 上述 G100S 测试时下行 FTTR 光口未接入物理 GPON 从光猫（`rx_power_dbm=-40.00 dBm`、`ploam_crc_ok=0`、`onu_online=0`）。因此 1490nm Class B+ 物理发射、双寄存器联锁、校准门控与多业务共存已实机闭环，而真实从光猫的 PLOAM 测距上线与 OMCI 业务下发仍需接实机从光猫进一步验证。

---

## 第二部分：上行 10G-EPON 对称（XES-PON）与 CTC 3.0 OAM 完整控制面

### 2.1 问题根因：7.3.8 内核与早期用户态之间的能力断层

在社区反馈（如 `G100P-17N6` / `vid=11` / `GN28L96` 对称 10G-EPON 线路，Issue #7）中，设备表现为光链路锁定、MPCP 完成注册并获取 LLID，但始终无法进入 CTC LOID 认证；即便最小化补丁跑通 LOID 认证后，仍出现 `Applied 0 flow(s)` 且 PPPoE PADI 发出后收不到 PADO。

代码级核查定位出根本原因：
- **7.3.8 内核层已完整就绪**：`target/linux/zte/patches-7.3/406-net-zx279133-direct-multiport-wan.patch`、`420-net-zx279133-pon.patch` 与 `722-net-zx279133-l2br-epon-untagged.patch` 已具备对称 10G-EPON（`mode=4`）所需的全部硬件初始化与 ioctl：
  - `xemac_init`（`0x1c0xxx` / `0x2008xx`）、UOPC `PRE_AFULL_GAP = 0x00100010` / `FIFO_SELECT0 = 0x0000a954`、RED 10G 上行 FEC 开销 `0x20080 = 1`；
  - 专用 `/dev/zte-pon` OAM 控制收发通道（IDM RX `word1 BIT(15)` 捕获 `0x8809`，TX 经 Ring 0 专用队列 Q8 `zx279133_idm_epon_oam_xmit` 发送）；
  - `ZTE_PON_IOC_SET_EPON_CHURNING`（向 `0x200814..0x200824` 写入 9 字节 Triple Churning 密钥）、`ZTE_PON_IOC_SET_EPON_CTRL`（`WAN_EN` / `SILENCE` / `FEC_TX`）与 `ZTE_PON_IOC_GET_EPON_INFO` v2；
  - 普通用户数据面描述符元数据编码 `0x08000000 | (((llid << 4) | qid) << 16) | llid`。
- **用户态 `zte-pon-tools` 滞后**：此前 `package/zte/zte-pon-tools/src/epon_oam.c` 仍停留在早期 526 行版本，导致五处关键协议断层：
  1. `/dev/zte-pon` 读出的 EPON `0x8809` 帧被直接送入 OMCI 解析器，而 `epon_oam.c` 仅监听 `AF_PACKET`；
  2. CTC 认证误用 `ExtOpcode 0x0a`（实为 DBA）而非标准 `0x05`；
  3. 缺少两阶段 CTC 版本协商（必须先以 `Version=0x00` 附列表通告，待 OLT 选定版本后回复严格 7 字节确认 TLV），且保活未回显 Remote Info TLV；
  4. **完全缺失 CTC Triple Churning（`ExtOpcode 0x09`）**：OLT 在 LOID 认证成功后下发下行加密协商请求，未回复 `New_Churning_Key` 并调用 `ZTE_PON_IOC_SET_EPON_CHURNING` 加载硬件密钥时，下行 PPPoE PADO 帧会被加密丢弃或被 OLT 阻断转发；
  5. **CTC 3.0 扩展变量与端口 VLAN 支持残缺**：`ONU-SN` 仍按 38 字节返回（CTC 3.0 要求 54 字节含 16B `Extended_Model`），`Capabilities-1/2/3`、IEEE FEC 与 `c7/0021` 端口 VLAN（含 `0x36/0x37` 对象上下文回显）均返回 `0x86` 不支持，且未调用 `ZTE_PON_IOC_SET_EPON_CTRL(WAN_EN=1)`。

### 2.2 完整 CTC 3.0 EPON OAM 状态机与协议覆盖

实现路径：`package/zte/zte-pon-tools/src/{epon_oam.c,main.c,uci_cfg.c,omci_flow.c,zte_pond.h}`

```mermaid
sequenceDiagram
    participant OLT as 10G-EPON OLT (CTC 3.0)
    participant Kern as npu-pon.ko (/dev/zte-pon + Ring0 Q8)
    participant Pond as zte-pond (epon_oam.c + main.c)

    Note over OLT,Kern: 1. 物理同步与 MPCP 注册 (assigned_llid, state=5)
    OLT->>Kern: Info OAMPDU (flags=0x0008 ACTIVE_SEND_LOCAL)
    Kern->>Pond: /dev/zte-pon read() (IDM BIT(15) 独占捕获)
    Pond->>Kern: /dev/zte-pon write() -> Ring0 Q8 (flags=0x0028, State=0x06, Config=0x14)
    OLT->>Pond: Info OAMPDU (flags=0x0050 + 0xfe Offer Version=0x00)
    Pond->>OLT: Info OAMPDU (flags=0x0050, State=0x00 + 19B 0xfe Offer 3.0/2.1/2.0)
    OLT->>Pond: Info OAMPDU (flags=0x0050 + 7B 0xfe Version=0x30)
    Pond->>OLT: Info OAMPDU (flags=0x0050 + 严格 7B 确认 TLV FE 07 OUI 01 30)

    OLT->>Pond: ExtOpcode 0x05 Auth Request (type=0x01 LOID)
    Pond->>OLT: ExtOpcode 0x05 Auth Response (44B LOID+Password 或 9B MAC-only NAK)
    OLT->>Pond: ExtOpcode 0x05 Auth Success (code=0x03)
    Pond->>Kern: ioctl(ZTE_PON_IOC_SET_EPON_CTRL, WAN_EN=1) + SET_DATAPATH

    OLT->>Pond: ExtOpcode 0x09 Triple Churning New_Key_Request (in_idx)
    Pond->>Kern: ioctl(ZTE_PON_IOC_SET_EPON_CHURNING, 9B key -> 0x200814..24)
    Note over Pond,Kern: 先写硬件解密密钥再回包，避免首个加密帧丢失
    Pond->>OLT: ExtOpcode 0x09 New_Churning_Key (out_idx, 9B key)

    OLT->>Pond: ExtOpcode 0x01 Get (c7/0001 54B SN, c7/0004/07/0c Cap, 07/0139 FEC)
    Pond->>OLT: ExtOpcode 0x02 Response (完整 CTC 3.0 编码)
    OLT->>Pond: ExtOpcode 0x03 Set (0x37 上下文 + c7/0021 端口 VLAN)
    Pond->>OLT: ExtOpcode 0x04 Set_OK (回显 0x37 上下文 + c7/0021 0x80)
    Pond->>Kern: SET_DATAPATH (推送解析后的 VLAN 流表与 service_ready=1)
```

核心协议与稳定性增强：
- **无重复帧控制通路与 `POLLERR` 防空转**：主路径收发均走 `/dev/zte-pon`（IDM 硬件捕获 `0x8809` 时帧不会重复送入以太网协议栈）；保留 `AF_PACKET` 仅作只读兜底，改用 `socket(AF_PACKET, SOCK_RAW, 0)` 后再 `bind(ETH_P_SLOW)`（避免全局通配注册触发 `synchronize_net()`），遇到 `POLLERR/POLLHUP` 立即关闭并退避 1s，根除网口 DOWN 时的 100% CPU 空转。
- **扩展变量表覆盖**：
  - `c7/0001` ONU-SN（CTC 2.x 返回 38 字节，CTC 3.0 返回 54 字节含 16B `Extended_Model`，支持 UCI `pon.main.onu_model` 覆盖 4 字节短型号）；
  - `c7/0002` FirmwareVersion (16B)、`c7/0003` ChipsetID (8B)、`c7/0004` Capabilities-1 (26B)、`c7/0005` Optical DDM (10B)、`c7/0007` Capabilities-2 (16B, HGU)、`c7/000c` Capabilities-3 (3B, IPv6/SLA)；
  - `07/0139` `aFECAbility`、`07/013a` `aFECmode`（对称 10G-EPON 遵循 IEEE 802.3av 强制保持 RS-FEC 开启，1G/非对称 10G 通过 `ZTE_PON_IOC_SET_EPON_CTRL` 动态切换）；
  - `c7/0021` Port VLAN（Tag / Translation / Trunk 模式）与 `0x36/0x37` 对象上下文透明回显。
- **认证模式与抗抖动状态机**：
  - 支持 UCI `pon.main.epon_auth_mode`（`auto` / `loid` / `mac`）：纯 MAC 认证或未配置 LOID 时回复标准 9B NAK（`desire=0x00`），避免发 36 字节全零触发 OLT 60s 静默惩罚；
  - 检测单轮轮询内的快速 MPCP 重注册（对比 `mpcp_tx_reg_ack` 与 `mpcp_dereg_cnt`），并在 OLT 重启 Discovery 时立即重采基线消除 `POLLPRI` 竞态；
  - 独立实现 IEEE 802.3ah 5s `lost_link_timer`、15s 僵尸 O5 自动无损 EMAC 软复位重注册，以及 EPON 模式下无条件运行 `zte_oam_periodic()`（不再误受 `oam_fd >= 0` 门控）。
- **与 `v4 SHM` 零冲突共存**：上述改动完整保留本仓库自定义的 C11 SeqLock mmap 遥测引擎（`pon_shm.c` / `rpcd_zte_pon.c`）与经过实网验证的 GPON/XG-PON OMCI 流解析逻辑（`omci_flow.c` 仅增补 EPON 状态 JSON 字段 `epon_auth_mode`、`oam_ctc_version`、`oam_churning_cnt` 与 `mib_count=0`）。

### 2.3 G100P-17N6：板型与光模块

| 板型标识 | VID | NAND / UBI | PEB | 兼容版本 | 上联光模块 |
| --- | ---: | --- | --- | --- | --- |
| `zte,g100s-17n3` | 14 | 512 / 464 MiB | 256 KiB | 2.0 | GN28L95 |
| `zte,g100p-17n3-256m` | 10 | 256 / 213 MiB | 128 KiB | 1.0 | GN28L95 |
| `zte,g100p-17n6` | 11 | 512 / 464 MiB | 256 KiB | 2.0 | GN28L96 |

N6 的原厂分区证据支持沿用 512 MiB 布局：环境区从 `0x300000` 开始，参数区从 `0x600000` 开始，内核与 UBI 分别从 `0x1c00000`、`0x2c00000` 开始。板型来自独立设备树，不能由 NAND 大小或兼容版本推断。WOE 保留双端口，N6 不使用 G100S 专用 TCF 内存区。

| 接入制式 | 规范模式名 | 本机出厂文件 | 文件内标识 |
| --- | --- | --- | --- |
| 对称 10G-EPON | `10gepon_sym` | `bob_GN28L96_epons.bin` | `XESPON` |
| XGS-PON | `xgspon` | `bob_GN28L96_gpons.bin` | `XGSPON` |
| XG-PON | `xgpon` | `bob_GN28L96_gpon.bin` | `XGPON` |

每份文件为 1,024 字节数据和 4 字节 CRC32。自动和手工校准都检查芯片、模式与校验值；首份损坏时只接受本机其他分区内同模式的有效副本。`calib_requested_mode` 保存规范名，切换对称度后不得复用旧状态。`_gpon` 文件不证明普通 GPON 可用；非对称 10G-EPON 也没有独立的 N6 出厂文件证据。

先执行 [RAM 中转检查](../INSTALL_GUIDE_ZH.md#n6-transit)。上联优先选硬件 I²C0，不把 PCA9535 扩展器当成光模块。下联 UX3326S 有出厂校准文件，但仍需核实伴生芯片、总线和 GPIO。Mini-OLT 默认关闭。离线 OAM 和校准测试不能证明实机注册、测距、认证、VLAN 下发或 PPPoE 收发成功；各制式需分别实测。

---

## 第三部分：源码与自动化回归索引

| 模块 | 仓库相对路径 | 说明 |
| --- | --- | --- |
| Mini-OLT 激光联锁内核补丁 | `target/linux/zte/patches-7.3/765-mfd-zx279201-fttr-laser-reset-and-ioctl-allowlist.patch` | `0x004400` + `0x030400` 双寄存器联锁、GPIO 6 复位、ioctl 白名单与掩码 |
| Mini-OLT `0x0702` 数据面补丁 | `target/linux/zte/patches-7.3/766-net-zx279133-companion-fttr-0702-datapath.patch` | `mini-olt` / `fttr0` 动态网口、4096 桶 MAC→GEM 表与防反射洪泛 |
| UX3326S I2C 校准与 DDM | `package/zte/zte-pon-tools/src/ux3326s_fttr.c` | `mtd3` CRC32 校验、10-bit/6-bit LUT 打包、16B FIFO 分块读与 DDM 解码 |
| Mini-OLT 服务与 ARM32hf 垫片 | `package/zte/zte-miniolt/{Makefile,src/libctsgw.c,files/*}` | 3,680 B freestanding `libctsgw.so`、`hexdump` 导入校验、`LD_PRELOAD` 隔离 |
| EPON / 10G-EPON 内核驱动 | `target/linux/zte/patches-7.3/{406,420,722}-net-zx279133-*.patch` | `mode=4` `xemac_init`、UOPC/USCH、Ring 0 Q8 OAM 与 Churning/Ctrl ioctl |
| CTC 3.0 EPON OAM 引擎 | `package/zte/zte-pon-tools/src/{epon_oam.c,main.c,uci_cfg.c,omci_flow.c,zte_pond.h}` | Passive Discovery、7B 确认、`0x05` 认证、9B Churning、扩展变量与端口 VLAN |
| `G100P-17N6` 板级兼容 | `package/zte/zte-rs/crates/{zte-sys,zte-pon-mgr,zte-sqm-engine,zte-pon-omci}` | GN28L96 模式选择、CRC、状态与手工校准 |
| 离线回归套件 | `tests/accel/test_fttr_miniolt.py`, `tests/pon/{epon_oam_test.c,verify.py}` | `765`/`766` C 单测、`libctsgw` Event 3 栈邻接测试、无 `od` 导入测试、CTC 3.0 帧级测试 |

### 本地复现离线回归

```sh
# 1. 下行 Mini-OLT (765/766/libctsgw/UX3326S/脚本隔离) 全套单测
python3 -B -m unittest -v tests/accel/test_fttr_miniolt.py

# 2. 上行 PON + CTC 3.0 10G-EPON Sym OAM 帧级 + symmetric_10g 回归
python3 -B tests/pon/verify.py
```
