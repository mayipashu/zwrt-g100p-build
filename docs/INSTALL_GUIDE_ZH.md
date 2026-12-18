# 中兴 ZXEN G100S-17N3 464 MiB 版安装与升级指南（`v1.3.0`）

<a id="n6-transit"></a>
## G100P-17N6：先做 RAM 中转验证

**N6（VID 11）尚未完成实机验收。不要执行下文的 17N3 刷机、环境变量或救砖命令。** 三个板型共用内核，不共用升级包。N6 的 512 MiB NAND、256 KiB 擦除块和 464 MiB UBI 对应 `zte,g100p-17n6` / `2.0`；即使同为 `2.0`，也不得使用 G100S 镜像。

1. 在电脑上用完整、来源可信的 N6 文件目录运行 `./g100p-17n6-migrate.sh --check --dir "$RELEASE"`，核对转运镜像、正式 FIT、辅助程序和校验清单。单独运行 `--check` 只是离线逻辑自检，不会连接设备，也不代表实机可用。
2. 先在**原厂系统**执行 `sh g100p-17n6-migrate.sh --stock-proof > /tmp/n6.proof`，将结果单独保存在电脑上。它把原厂 VID、活动槽与本机环境区和参数分区摘要绑定。过渡内核会覆盖启动命令行，不能从它的 `/proc/cmdline` 反推原厂 VID。任何字段缺失或冲突都应停止。
3. 断开光纤，保留串口控制台和有线管理链路。仅从外部把 `G100SP-17N6-512M-transit.itb` 启动到 RAM；不写原厂槽、不执行 `saveenv`。确认首个兼容串和 `/tmp/sysinfo/board_name` 都是 `zte,g100p-17n6`，根在 RAM，未挂载闪存、无 UBI 自动附着。中转树不接管光口电源、TX 和 LED；先核对原厂引脚表与电平，不能凭 17N3 极性驱动 GPIO。
4. 逐口验证 PHY 地址、复位、协商速率、插拔恢复和实际 LAN 标签；确认 ZX279201 身份与桥接关系，`eth0` 是内部通道。核实 LED/按键、I²C0 光模块、I²C1 下联器件、PCA9535 地址、PCIe 和 MT7993。无线校准取自本机只读 JFFS2 `wlan:/caldata` 的前 7,680 字节，不能用固定物理偏移或另一台设备的数据。
5. 从控制台独立核对本次中转的 SSH 主机密钥，并配置非交互密钥登录。在电脑上执行 `./g100p-17n6-migrate.sh --backup --host "$IP" --dir "$RELEASE" --proof "$PROOF" --backup-dir "$BACKUP"`，再执行 `./g100p-17n6-migrate.sh --verify-backup --backup-dir "$BACKUP"`。备份目录须在仓库和发布目录以外且尚不存在。备份包含 512 MiB 纠错后主区、各分区摘要和物理坏块图；坏块以 `0xff` 占位，不含 OOB。它不是可直接整片覆盖的裸镜像，跳坏块的原厂导出也不能按物理偏移写回。
6. **当前验证到此为止。** 在真实硬件上确认坏块分布、环境区 CRC、15 MiB 启动读取边界、UBI 容量和可用恢复路径后，才可评估 `--install`。该命令会覆盖原厂系统，要求签名固件及手工确认；先回读系统和内核，再单独更新并回读启动环境，不写引导程序、不自动重启。写入中断时保持供电和 RAM 控制台。此布局没有常驻救援槽。

## 以下仅适用于 G100S-17N3

下文命令和旧文件名对应 v1.3.0。使用 [v2.3.0 发布包](../README.md#选择固件)时，512M 版 17N3 请选 `G100SP-17N3-512M-transit.itb` 和 `G100SP-17N3-512M-sysupgrade.bin`，迁移脚本与校验清单须来自同一次发布。

**G100P-17N3 的 256 MiB 版请使用[专门的迁移说明](G100P_256M_PORT_ZH.md)，禁止套用下方分区和镜像。** 已经是 G100S 464 MiB 单系统的用户可以直接看[日常版本升级](#四场景-b日常版本升级已是-464m-单系统)。

本教程适用于 **Windows / macOS / Linux**，覆盖**原厂中兴系统免拆机直刷**、**日常 Web 一键升级**、**首次联网与全锥型 NAT / 2.5G 配置**、**签名在线 `kmod` 源安装**以及 **USB-TTL 串口救砖**全流程。

- **正式版下载**：[Releases / v1.3.0](https://github.com/Heroicus/ZWRT-G100S-17N3/releases/tag/v1.3.0)
- **签名在线 `kmod` 源**：`https://heroicus.github.io/ZWRT-G100S-17N3/kmods/v1.3.0/packages.adb`
- **刷完默认后台**：`http://192.168.100.1/`（默认密码 `password`，默认简体中文）
- **分区架构**：**464 MiB 单系统 UBI 布局**（`compat_version = 2.0`，可写 `/overlay` 约 **385 MiB**）

---

## 一、适用机型与安全红线（动手前必看）

- 本页仅适用于 **ZTE ZXEN G100S-17N3**（`vid=14`、512 MiB 闪存、464 MiB UBI 目标布局）。
- **严禁跨板刷机**：切勿刷入 `F7715TV3`、`G7615`、`F7005MV3` 等其他 ZX279133 光猫。
- **三条安全红线**：
  1. **严禁擦写原厂 `/dev/mtd1` 的 `0x000000 ~ 0x2fffff` 区域**（该区域为 U-Boot 本体；U-Boot 环境变量位于 `0x300000`，大小 `0x20000`，占单个 `0x40000` 擦除块）。
  2. **全程使用网线直连 LAN 口**，刷写与重启期间**严禁断电**。
  3. 刷入 464 MiB 单系统会合并原厂双系统与插件分区，**务必先将原厂关键分区备份并保存到电脑**。

### 464 MiB 单系统闪存分区表

| 分区 | 偏移 | 大小 | 说明 |
| --- | --- | --- | --- |
| `mtd0` – `mtd6` | `0x0000000` – `0x1bfffff` | `28 MiB` | **完整保留原厂引导、Env、出厂参数/光模块校准（`mtd3`）与 Wi-Fi 校准（`mtd4`）** |
| `mtd7` (`kernel`) | `0x1c00000` | `16 MiB` | Linux `7.3.8` 内核 FIT 槽（限制 `≤ 15 MiB`，留 1 MiB 坏块冗余） |
| `mtd8` (`ubi`) | `0x2c00000` | **`464 MiB`** | 动态 UBI 卷（`rootfs` + 约 **385 MiB** 可写 UBIFS `rootfs_data`） |
| 末尾保留区 | `0x1fc00000` | `4 MiB` | SPI-NAND 原厂坏块表（BBT），全程不触碰 |

### 首次迁移前保留原厂备份

原厂分区编号和新布局不同。迁移会写入新的内核，并将从 `0x2c00000` 到 `0x1fbfffff` 的区域用于 UBI。已有 iStoreOS 的配置导出包无法还原被覆盖的原厂系统。

1. 保存本机型号、原厂 `/proc/mtd`、启动参数、分区偏移、擦除块大小及坏块信息。先确认本机实际布局，再选用对应的备份工具。
2. 备份完整闪存或足以恢复本机所有分区的镜像。范围包括引导程序与环境、出厂参数、光学校准、无线校准、用户配置、两套内核和根文件系统、`framework`、`framework1`、`plugin_data`。部分设备把根文件系统列为内核槽的子区间。按实机偏移核对覆盖范围，避免漏掉第二个系统槽和插件数据。
3. 大文件直接保存到电脑。记录读取方式、是否包含 OOB 和坏块处理方式，核对文件大小和 SHA-256 后另存一份。若有读取错误或文件不全，先停止迁移。备份可能含有设备凭据，切勿公开上传。

下文提到的几个小分区备份只能用于核对配置，不能代替完整的原厂备份。

---

## 二、准备文件与校验 SHA-256

从 **[v1.3.0 Release](https://github.com/Heroicus/ZWRT-G100S-17N3/releases/tag/v1.3.0)** 下载下列文件到电脑同一目录。日常 Web 升级只需对应的 `squashfs-sysupgrade.bin` 与 `SHA256SUMS.txt`：

- `istoreos-zte-zx279133-zte_g100s-17n3-squashfs-sysupgrade.bin`（正式版 464M 固件）
- `istoreos-zte-zx279133-zte_g100s-17n3-transit-464m-initramfs.itb`（轻量 XZ 内存过渡/救砖镜像，约 10 MiB）
- `g100s-migrate-464m.sh`、`g100s_mk_env.py`、`mtd_erase_strict`（原厂直刷辅助工具）
- `SHA256SUMS.txt`

下载完成后务必先核对哈希值：
- **macOS / Linux**：
  ```bash
  # 只核对日常升级镜像。匹配行必须恰好一条，校验结果必须为 OK。
  image=istoreos-zte-zx279133-zte_g100s-17n3-squashfs-sysupgrade.bin
  awk -v name="$image" '$2==name {print; n++} END {if(n!=1) exit 1}' SHA256SUMS.txt > image.sha256 &&
    shasum -a 256 -c image.sha256
  # 首次迁移时还要逐项核对下载的 .itb 和工具。总清单含两种板型的文件。
  ```
- **Windows PowerShell**：
  ```powershell
  Get-FileHash istoreos-zte-zx279133-zte_g100s-17n3-squashfs-sysupgrade.bin -Algorithm SHA256
  Get-FileHash istoreos-zte-zx279133-zte_g100s-17n3-transit-464m-initramfs.itb -Algorithm SHA256
  ```

---

## 三、场景 A：原厂中兴系统免拆机直刷（Zero-TTL）

本流程会改写空闲系统槽和启动环境，先进入内存过渡系统。确认备份齐全、机型及分区正确后，才可以在过渡系统中格式化 464 MiB UBI 并写入完整固件。任何写入阶段都不能保证断电后自动恢复。

### 步骤 1：开启原厂 Telnet 并备份原厂关键分区

1. 开启光猫原厂 Telnet（参考 [Heroicus/G100S-17N3-Telnet-Persistence](https://github.com/Heroicus/G100S-17N3-Telnet-Persistence)），电脑网线直连 LAN 口（假设电脑 IP 为 `192.168.1.100`，按实际替换）。
2. 登录原厂后台提前抄录：**12 位 PON SN**、**PON MAC**、**LOID 及密码**、**宽带拨号 VLAN ID**、**PPPoE 账号密码**。
3. Telnet 登录 `192.168.1.1`，运行 `cat /proc/mtd` 核对原厂分区（确认 `mtd1` 为 `u-boot`、`mtd9` 为 `kernel1 @ 0x1c00000`、`mtd10` 为 `kernel2 @ 0x5c00000`），并备份关键分区到电脑妥善保存：

```sh
nanddump --bb skipbad -s 0x300000 -l 0x20000 -f /tmp/env_stock.bin /dev/mtd1
nanddump --bb skipbad -f /tmp/param_tags.bin /dev/mtd3
nanddump --bb skipbad -f /tmp/wlan.bin /dev/mtd4
nanddump --bb skipbad -f /tmp/usercfg.bin /dev/mtd5
```

将 `/tmp/env_stock.bin` 等备份文件拷贝回电脑固件目录，并用以下命令核对原厂 Env CRC32 是否合法：
```bash
python3 g100s_mk_env.py show env_stock.bin
```
> 提示：若 `cat /proc/cmdline` 显示原厂当前正运行在 `mtd9` 而非 `mtd10`，请把下方步骤 2/3 中的 `0x1c00000` 与 `/dev/mtd9` 改为空闲槽 `0x5c00000` 与 `/dev/mtd10`。

### 步骤 2：在电脑生成单次自撤防过渡 Env 并开启临时 HTTP

- **macOS / Linux / Windows Git Bash**：
  ```bash
  python3 g100s_mk_env.py make env_stock.bin env_stage1.bin \
    'zwrt_disarm=setenv bootcmd zxboot' \
    'zwrt_save=saveenv' \
    'zwrt_load_k=nand read 0x88000000 0x1c00000 0xf00000' \
    'zwrt_boot=bootm 0x88000000#config-1' \
    'bootcmd=run zwrt_disarm zwrt_save zwrt_load_k zwrt_boot; zxboot'

  python3 -m http.server 8000
  ```
- **Windows PowerShell**：
  ```powershell
  python g100s_mk_env.py make env_stock.bin env_stage1.bin `
    "zwrt_disarm=setenv bootcmd zxboot" `
    "zwrt_save=saveenv" `
    "zwrt_load_k=nand read 0x88000000 0x1c00000 0xf00000" `
    "zwrt_boot=bootm 0x88000000#config-1" `
    "bootcmd=run zwrt_disarm zwrt_save zwrt_load_k zwrt_boot; zxboot"

  python -m http.server 8000
  ```

### 步骤 3：在原厂 Telnet 写入过渡镜像并重启进内存

```sh
cd /tmp
wget -O mtd_erase_strict http://192.168.1.100:8000/mtd_erase_strict && chmod +x mtd_erase_strict
wget -O transit.itb http://192.168.1.100:8000/istoreos-zte-zx279133-zte_g100s-17n3-transit-464m-initramfs.itb
wget -O env_stage1.bin http://192.168.1.100:8000/env_stage1.bin

# 写入空闲槽 mtd9 并逐字节回读校验
/tmp/mtd_erase_strict /dev/mtd9 0x0 0xf00000
nandwrite -p -s 0x0 /dev/mtd9 /tmp/transit.itb
ITB_SZ=$(wc -c < /tmp/transit.itb)
nanddump --bb skipbad -s 0x0 /dev/mtd9 | head -c "$ITB_SZ" > /tmp/rb_itb.bin
cmp -s /tmp/transit.itb /tmp/rb_itb.bin && echo "ITB_VERIFY_OK"
rm -f /tmp/rb_itb.bin

# 写入单次自撤防过渡 Env 到 mtd1 @ 0x300000 并回读校验
/tmp/mtd_erase_strict /dev/mtd1 0x300000 0x40000
nandwrite -p -s 0x300000 /dev/mtd1 /tmp/env_stage1.bin
nanddump --bb skipbad -s 0x300000 -l 0x20000 -f /tmp/rb_env.bin /dev/mtd1
cmp -s /tmp/env_stage1.bin /tmp/rb_env.bin && echo "ENV_VERIFY_OK"
```

> **安全检查**：必须同时看到 **`ITB_VERIFY_OK`** 和 **`ENV_VERIFY_OK`** 后，再执行：
> ```sh
> sync && reboot
> ```
> 等待约 **35–45 秒**，设备将启动至内存过渡系统（IP **`192.168.1.1`**，免密 SSH `root`）。

### 步骤 4：在内存过渡系统写入 `v1.3.0` 正式固件

#### 方式 1：macOS / Linux / Git Bash（一键脚本，推荐）
```bash
chmod +x g100s-migrate-464m.sh
./g100s-migrate-464m.sh --check --dir .
./g100s-migrate-464m.sh --stage2 --clean --dir .
```

#### 方式 2：Windows PowerShell（等价手工命令）
1. 上传正式版固件到光猫内存 `/tmp/`：
   ```powershell
   scp -O istoreos-zte-zx279133-zte_g100s-17n3-squashfs-sysupgrade.bin root@192.168.1.1:/tmp/sysupgrade.bin
   ssh root@192.168.1.1
   ```
2. 在光猫 SSH 中依次执行：
   ```sh
   set -e
   # 1) 确认处于 464M 内存过渡环境且 mtd8 未挂载
   grep -q 'zte,g100s-17n3' /proc/device-tree/compatible
   grep -q '^mtd7: 01000000 .* "kernel"' /proc/mtd
   grep -q '^mtd8: 1d000000 .* "ubi"' /proc/mtd
   ! grep -qE ' (/overlay|ubi0:rootfs) ' /proc/mounts
   [ -z "$(ls -d /sys/class/ubi/ubi[0-9]* 2>/dev/null)" ]

   # 2) 刷前合法性预检
   sysupgrade -T -n /tmp/sysupgrade.bin

   # 3) 格式化 464 MiB UBI 分区
   ubiformat /dev/mtd8 -y

   # 4) 写入 464M 单系统永久启动命令
   /usr/sbin/zwrt-env-init-cfg /tmp/fw_env.config
   fw_setenv -c /tmp/fw_env.config -s - <<'ENVEOF'
   zwrt_load_k nand read 0x88000000 0x1c00000 0xf00000
   zwrt_boot bootm 0x88000000#config-1
   bootcmd run zwrt_load_k zwrt_boot
   zwrt_disarm
   zwrt_mig_disarm
   zwrt_perm
   zwrt_arm1
   zwrt_arm2
   zwrt_try1
   zwrt_try2
   zwrt_rescue
   ENVEOF
   fw_printenv -c /tmp/fw_env.config bootcmd zwrt_load_k zwrt_boot

   # 5) 原子刷入 v1.3.0 正式固件并自动重启（约 30~50 秒 SSH 断开属正常）
   sysupgrade -n /tmp/sysupgrade.bin
   ```

等待 **60–90 秒** 系统首次初始化完成后，进入 **[第五章：首次联网与光猫配置](#五首次进入后台与上网配置)**。

---

## 四、场景 B：日常版本升级（已是 464M 单系统）

先在 SSH 核对 `cat /tmp/sysinfo/board_name` 为 `zte,g100s-17n3`，`cat /proc/mtd` 显示 `mtd8: 1d000000 ... "ubi"`，兼容版本为 `2.0`。下列示例按当前管理地址替换 IP。升级前导出配置，并使用有线管理。此场景无需迁移、格式化或改动引导环境。

- **Web 一键升级（推荐）**：
  1. 登录后台 **系统 → 备份与升级 → 刷写新的固件**。
  2. 上传 `istoreos-zte-zx279133-zte_g100s-17n3-squashfs-sysupgrade.bin`。
  3. 常规同系列升级可勾选「保留配置」，大跨度升级建议先导出配置备份后不保留配置干净刷入。
  4. 等待重启和有线管理恢复。5 GHz 使用 DFS 信道时可能还要等待雷达检测，检查网页是否显示接入点已启用。
- **命令行升级（可选）**：
  ```sh
  scp -O istoreos-zte-zx279133-zte_g100s-17n3-squashfs-sysupgrade.bin root@192.168.100.1:/tmp/sysupgrade.bin
  ssh root@192.168.100.1 'sysupgrade -T /tmp/sysupgrade.bin && sysupgrade -k /tmp/sysupgrade.bin'
  ```

> 升级脚本 `zte_g100s_do_upgrade()` 会先将新 `rootfs` 写入 UBI `mtd8`，确认成功后再擦写 `mtd7` 内核并做 SHA-256 逐字节回读校验，校验失败请停止操作。保留配置升级仍会重启，期间有线和无线都将中断。

---

## 五、首次进入后台与上网配置

1. 电脑网线直连 LAN 口，网卡设为 **自动获取 IP（DHCP）**。
2. 浏览器访问 **`http://192.168.100.1/`**（默认密码 `password`；建议首次登录后在 **系统 → 管理权** 修改管理员密码）。
3. 点击左侧菜单 **光猫模块** 完成接入配置：

### 1. 光猫配置（`光猫模块 → 光猫配置`）
- **基础接入与认证**：
  - **启用内置光猫**：保持开启。
  - **光猫工作制式**：按运营商线路和当前硬件支持列表选择。宽带套餐速率不能判断接入制式。
  - **光猫序列号（PON SN）**：留空会自动读取本机出厂 SN；若替换原运营商光猫，可填入原光猫 12 位 SN。
  - **宽带逻辑标识（LOID） / 密码 / 注册密码**：按运营商工单填写（电信/联通多为 LOID，移动多为 Password / SN）。
- **宽带拨号与全锥型 NAT**：
  - **全锥型 NAT（FullCone NAT）**：推荐选择 **高性能全锥型 NAT**，改善主机/PC 联机游戏 NAT 类型与 P2P 连通性。
  - **NPU 硬件流量卸载**：在硬件加速页同时检查保存的设置、已加载的流表及实际硬件连接计数。
  - **WAN 拨号物理接口 / VLAN**：按当地宽带填写（如电信常见 `pon.41`，无 VLAN 标签则直接填 `pon`）。
  - **WAN 接入协议与账密**：选择 `PPPoE 拨号`（或 DHCP），填入宽带账号密码，开启 **WAN 口 MTU 钳制** 与 **IPv6 拨号**。
- 点击底部 **保存并应用**。
  > 配置应用可能重载网络或防火墙并中断已有连接。等待 LuCI 确认或回滚后，再核对运行状态。

### 2. 检查联网与 2.5G 网口（`光猫模块 → 概览状态`）
- **光路与注册状态**：XG-PON 查看 O5 注册和业务就绪状态。LOID 认证结果取决于线路。LOS 时收发功率不可用。
- **物理网口与 2.5G 桥接**：分别核对 ZX279201 的内部主干和 LAN1 电口。外部网口速度由对端、线缆与物理层协商结果决定。
- **NPU 硬件加速与系统**：核对实际流表、NAT 规则和 TCP 拥塞控制。无线速率及 MRU、MLO 的限制见[开关说明](WIFI7_SWITCHES_ZH.md)。

### 3. 硬件流控与诊断维护
- **`光猫模块 → 硬件加速`**：按需开启 8 级硬件队列 **智能流控（SQM）** 与负载自适应调速（Autorate），防止 BT/P2P 下载拖慢网页与游戏。
- **`光猫模块 → 诊断维护`**：提供一键重注册光猫、执行 BOSA 光模块校准、下载原厂 `mtd3` 参数/校准分区备份、导出脱敏诊断包，以及查看 `zte-pond` 运行事件、OMCI 抓包与底层寄存器。

---

## 六、场景 C：USB-TTL 串口应急救砖

若因极端断电或误操作无法进入系统，准备 3.3V USB-TTL 模块（波特率 **`115200 8N1`**，**切勿接 VCC 供电线**，只接 TX / RX / GND）并网线直连 LAN 口：

1. 电脑设置静态 IP **`192.168.1.100`**，在 TFTP 服务器根目录放入 `istoreos-zte-zx279133-zte_g100s-17n3-transit-464m-initramfs.itb`。
2. 给光猫通电，在串口终端按任意键中断进入 U-Boot `=>` 命令行，依次输入 4 行命令拉起内存系统：

```text
setenv ipaddr 192.168.1.1
setenv serverip 192.168.1.100
tftpboot 0x88000000 istoreos-zte-zx279133-zte_g100s-17n3-transit-464m-initramfs.itb
bootm 0x88000000#config-1
```

3. 等待约 **35 秒**，系统将从内存启动（IP `192.168.1.1`，SSH 免密 `root`），直接按上文 **[场景 A · 步骤 4](#步骤-4在内存过渡系统写入-v130-正式固件)** 上传并刷入 `squashfs-sysupgrade.bin` 即可完整恢复。

---

## 七、常见问题排查（FAQ）

- **1. 概览页显示 `LOS 告警（无光信号）`？**
  - 检查光纤尾纤是否插紧、接头是否为 SC/APC（绿头）或 SC/UPC（蓝头）匹配、光纤弯折是否过小；确认入户分光器链路正常。
- **2. 一直停在 `O2 / O3 / O4` 或提示 `O7 静默`？**
  - 检查 **光猫配置 → 基础接入与认证** 中的工作制式（XG-PON vs GPON）、SN、LOID、Password 与运营商标识（`CTC` / `CMCC` / `CUCC`）是否与原厂光猫一致；部分地区需在「设备标识与伪装」同步原光猫 MAC 或将 OMCC 版本设为 `0xa0`。
- **3. 如何在线安装 Docker / CAKE / USB 网卡等内核模块（`kmod-*`）？**
  - `v1.3.0` 使用 Linux 7.3.8。预编译固件通过 `/etc/apk/repositories.d/g100s-kmods.list` 指向对应版本的签名源。请使用与所装版本一致的内核包。自行构建时请使用自己的密钥和软件源。
- **4. 需要使用 Samba4 文件共享或网页终端（ttyd）但未自动启动？**
  - 为给 512 MiB 内存机型留足余量，`v1.3.0` 在全新未配置安装时默认关闭空闲的 `samba4`/`wsdd2`/`avahi-daemon`/`dbus`/`ttyd`（保留配置升级且已配置共享的用户不受影响）。如需使用，直接在后台 **系统 → 启动项** 开启 `samba4`（或 **服务 → 终端** 勾选启用 `ttyd`）即可。
- **5. 忘记后台密码或改错网络配置进不去后台？**
  - 通电运行状态下长按机身后部 `Reset` 孔 **10 秒** 等待重启，或接串口进入命令行执行 `firstboot -y && reboot` 恢复出厂默认（`http://192.168.100.1/`，密码 `password`）。
