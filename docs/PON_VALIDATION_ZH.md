# 光猫模块三页核对记录

本记录覆盖概览状态、光猫配置、诊断维护。硬件加速独立页面不在这组测试内。

## 原厂逻辑和本机接口

核对 G100S 原厂页面的显示分支，未引入原厂代码或设备资料。原厂页面与当前驱动使用不同枚举和单位。

| 原厂页面或接口 | LuCI 的处理 | 验证范围 |
| --- | --- | --- |
| `pon_status_link_info_t.gch` 按接入类型选择 GPON 或 EPON | 按驱动制式切换，EPON 隐藏 ONU-ID / EqD、OMCI、PLOAM、GEM 及 OMCI 抓包入口 | 原厂模板核对、模拟渲染 |
| `gpon_status_link_info_t.gch` 按 OperationState 5 判注册 | O5 和业务就绪分别判断，网卡 UP 不能替代注册状态 | 模拟 O1 至 O7、驱动缺失和 TX 禁用 |
| `epon_status_link_info_t.gch` 按 LoidState 2 判认证 | 当前 `epon_oam.c` 和 `uci_cfg.c` 中认证成功为 1，2 表示账号不存在。EPON 链路和认证均成立才标记注册 | 模拟成功、失败及守护进程与驱动报告冲突 |
| 两个原厂链路页面在 LOS 时隐去收发功率 | 同时隐藏 RX、TX、标尺指针和趋势。现有 RPC 已换算为 dBm、V、mA、℃，只将 V 转为 mV，功率显示一位小数 | 模拟 LOS、空值、零偏置、单位和精度 |
| `pon_net_loid_conf_t.gch` 与 `pon_net_loid_conf_js.gch` 涉及地区、注册结果、业务下发等条件 | 本机只按已有驱动及 OAM 字段展示。输入上限按当前后端字节数校验 | 未复现原厂各省平台流程，未对运营商注册平台联调 |

## FEC、GEM 统计和加密

内核依据为 [ZX279133 PON 驱动及 UAPI](../target/linux/zte/patches-7.3/420-net-zx279133-pon.patch)，用户态依据为 [EPON 采样](../package/zte/zte-pon-tools/src/zte_epon_fec.h)、[共享内存](../package/zte/zte-pon-tools/src/pon_shm.c)、[命令行状态](../package/zte/zte-pon-tools/src/ponctl.c) 与 [OMCI 业务流](../package/zte/zte-pon-tools/src/omci_flow.c)。

| 原厂项目 | 可用证据和显示边界 |
| --- | --- |
| EPON FEC | 只读 `ZTE_PON_IOC_GET_EPON_INFO` 返回 `fec_rx_en` 和 `fec_tx_en`。概览详情分别显示驱动记录的接收与发送开关。两方向可不同，不合并为原厂单一布尔值，不据此判断纠错效果。未初始化、读取失败、版本或模式不符时标为未上报。 |
| GPON / XG-PON FEC | `zx279133_pon_set_profile` 使用单个突发配置的 `fec_ind`，没有公开当前链路统一启用值。保持未上报。 |
| GEM 收发帧及字节 | `zx279133_pon_bind_stat_monitors` 最多绑定两个 GEM 监测槽，可能包含 OMCC。同一 GEM 可以被多条流共享，逐流汇总可能重复或遗漏。未提供可核对原厂四个总量的接口。 |
| EPON 收发包及字节 | `pon_sta_rx_pkts` 和 `pon_sta_tx_pkts` 是以太网 MAC 包计数，未提供同口径字节总数。现有端口卡片展示 netdev 统计，未用它替代原厂 EPON 统计。 |
| GEM 加密 | 原厂仅在地区码 211 或 711 显示逐 GEM 加密状态。流表 `aes_enable` 是配置，实际写入还受方向、组播和密钥状态约束。没有逐 GEM 的有效加密读回，未据配置宣布加密已生效。 |
| EPON 加密 | 原厂同样限制地区。驱动 `churning_active` 记录密钥设置路径状态，缺少地区与原厂加密枚举对应关系，未显示为加密状态。 |

FTTR 的 TX 禁用标志和从光猫在线数不能证明实际发光状态。

## LAN1 与 FTTR

[ZX279201 驱动](../target/linux/zte/patches-7.3/433-mfd-zx279201.patch) 的 `ethernet_links` 是多行只读节点。采样器检查 SPI 设备的 `of_node/compatible` 列表，精确匹配 `zte,zx279201`。无可读新节点时才尝试旧的 `zx279201_status`。新节点不提供数值芯片 ID，因此该值留空。

| 页面信息 | 判定依据 |
| --- | --- |
| 芯片已就绪 | 驱动成功返回 CPU PLL、CDR 和内部 XMAC0 三项有效状态。三项均可读表示管理接口响应。 |
| 10G 主干 | CPU PLL、CDR 和内部 XMAC0 三项均为 1 才显示锁定。 |
| 2500BASE-X | RJ45 侧 PLL 和 XMAC3 均为 1，代表内部接口连接。 |
| LAN1 电口 | `rj45_link`、`rj45_speed_mbps` 和 `rj45_duplex` 独立表示铜口协商结果。PHY 读取失败显示未上报。流量仍来自 lan1 的网络设备计数。 |
| FTTR 光口 | 单独使用 FTTR 的驱动状态和从光猫在线数。以太网状态不能推导光口状态。 |

测试用临时目录模拟 SPI 设备树及状态文件，运行实际 C 采样代码，覆盖 1000 Mbps、2500 Mbps、PHY 错误、断线、主干失锁、无效字段、旧接口回退及未知芯片 ID。没有在这个离线测试中验证驱动装载、DHCP 获取或 FTTR 物理状态。

## 测试覆盖

在仓库根目录执行 `python3 tests/pon/verify.py`。需要 Python 3、Node.js 18 或更新版本、C11 编译器及 POSIX shell。测试运行实际 LuCI JS，以模拟 DOM、表单与 RPC 代替浏览器和设备。管理脚本的 `capabilities` 使用临时设备树。停用和配置应用在临时目录中运行，驱动、服务及网络命令由测试桩替代。FEC 测试从本仓库内核补丁提取 UAPI，使用模拟 ioctl 验证四种收发组合和异常返回，同时对 ponctl.c、pon_shm.c 进行宿主机语法检查。macOS 上补充了类型和 ioctl 宏的兼容头，仅用于宿主机检查。

| 页面 | 离线验证 | 仍需在对应版本实机核对 |
| --- | --- | --- |
| 概览状态 | 光路状态和单位、EPON 双向 FEC 和旧值清除、FTTR 状态、端口名、重复采样去重、SHM 切换 CLI、无效结果拒绝、SeqLock 及环形缓冲区 | 实际光功率、EPON 驱动读数、链路切换、端口速率、硬件流表、温度和拓扑变化 |
| 基础接入与认证 | 设备树三组制式、能力缺失时仅保留当前值、LOID 和注册密码边界、GEM 保留项只读 | 局端注册、制式切换及重启持久化 |
| 宽带拨号和 NAT | WAN 协议写入、卸载开关组合、现有暂存拦截、范围外并发变更拦截、LuCI 回滚保护入口 | PPPoE、IPv6、实际规则命中和端到端流量。选择不拨号不会自动创建网桥 |
| 设备标识和高级设置 | 协议字段依赖、隐藏时保留配置、出厂字段只补全空白输入框、未保存编辑不被覆盖 | 出厂分区读取、身份回填、OMCI 和 OAM 互通及校准 |
| 诊断维护 | 事件格式、四种 OMCI 筛选、EPON 隐藏抓包、操作回执、停用服务或驱动失败、三种导出路径和 ACL。文件下载由模拟函数接收 | 实际抓包、寄存器、剪贴板、文件内容与清理、重新注册、重载、校准及停用光口 |

## 保存、应用及权限

- 出厂标识按钮只使用当前读到的出厂信息，在表单补全空白的 SN、厂商代码、型号和硬件版本。保持已编辑的值，不触发提交、服务重载或页面刷新。
- “保存”仅暂存。“保存并应用”先用 [LuCI 的 RPC 接口](https://github.com/jjm2473/luci/blob/istoreos-25.12/modules/luci-base/htdocs/luci-static/resources/rpc.js) 核对整个会话的待应用项。已有暂存时需先通过 LuCI 更改列表处理。表单保存后复查配置文件、段名和字段范围，检查通过才调用 [ui.changes.apply(true)](https://github.com/jjm2473/luci/blob/istoreos-25.12/modules/luci-base/htdocs/luci-static/resources/ui.js) 进入带连接确认和回滚保护的原生流程。该流程依赖 LuCI 会话，应用期间应避免其他标签页同时修改配置。
- [zte-pond 初始化脚本](../package/zte/zte-pon-tools/files/zte-pond.init) 仅在收到 pon 配置变更事件时通过 procd 调用 [管理脚本](../package/zte/luci-app-zte-pon/root/usr/sbin/zte-pon-mgr) 的 apply。普通启动不经此事件。当管理脚本已下发参数后需要启动守护进程时，跳过重复的校准与驱动应用。没有安装管理脚本时保留原来的服务重载触发器。
- LuCI 连接确认只证明管理通道可用。光口参数是否正确、业务是否恢复，仍需核对实际遥测。管理脚本应用失败会写入系统日志并在配置页标明失败。停用请求会检查守护进程、接口操作和驱动回执，不能据回执推断物理发光状态。
- PON 权限仅允许查询硬件加速状态，未授予通用 NPU 命令权限。备份下载、原始分区和诊断包文件的读取与删除均限写权限。测试检查权限清单和模拟命令回执，真实会话的权限边界还需在目标固件核对。

## 现机只读检查

2026-12-12 在更新前的 G100S 上确认三页资源已安装，`zte.pon` 注册了 tick 和 snapshot，驱动设备、共享内存与守护进程套接字存在。管理脚本上报 xgpon 和 10gepon_asym。没有在此检查中写入配置、抓取设备身份数据、操作光路或进行真实下载。该结果只证明原有系统接口存在，不代表候选固件已经完成浏览器或硬件验收。

## v1.3.0 G100S 实机只读验收

在保留配置升级后的 `r0-2d4aebd4` 上，使用 Chrome 打开实际 LuCI 页面，并通过设备端 RPC 与内核状态交叉核对。

- **概览状态**显示 XG-PON O5、实时光功率和 60 次采样、ZX279201 就绪、10G 主干已锁定。共享内存和实时助手的桥接状态一致。光功率、偏置、电源电压与温度核对了实时遥测和命令行读数。
- **光猫配置**的四组表单均可打开，选中值与本机 XG-PON、PPPoE、全锥型 NAT 和硬件流表设置一致。未改动运营商认证或触发配置提交。
- **硬件加速**的五个子页均可打开，检查了硬件流表、NAT、TCP、CPU 和八级队列。LAN1 外部电口断开时没有显示假速率。两个 MLO 链路已启动，同时显示无单链路 WOE 站点。
- **诊断维护**读到 64 条运行事件和 32 条 OMCI 记录，核对了现有报文筛选及寄存器快照。未触发校准、重新注册、停用光口或分区导出。

上述结论限于本次实机和线路。EPON、其他运营商配置、FTTR 从设备接入及故障恢复场景仍按上文列出的证据范围理解。

## v1.4.0 G100S 实机验收（r0-bcb15ee6）

在 G100S-17N3 上以保留配置方式升级至 `r0-bcb15ee6`（`8fcfd558...`）后，对统一五页 ONT 控制中心（概览状态、光猫配置、硬件加速、智能漫游、诊断维护）与 FTTR 下行 Mini-OLT 进行了实机核对：

- **统一入口与页面资源**：`wireless.js` 及全部 8 个 ONT 控制中心静态资源（`zte-pon.css`、`zte-roam.css`、`api.js`、`status.js`、`config.js`、`diagnostics.js`、`zte-sqm.js`、`zte-roam.js`）均返回 HTTP 200，原有重复子导航已收敛为单一左侧菜单入口。
- **上联 XG-PON 与宽带业务**：保留配置冷启动后 XG-PON 达到 `O5`、`service_ready=1`、`init_errno=0`，PPPoE 正常拨号在线，内核零告警。
- **FTTR 下行 Mini-OLT 与双寄存器硬件激光互锁**：`zte-miniolt r3` 在 `procd` 下自动拉起且 `fttr0` 加入 `br-lan`（`spi errors=0`、`dtx_tx_cfg=0x00000036`、`laser_allowed=1`）。UX3326S 光模块实时 DDM 读数为 1490nm Class B+ 正常发光（`temp_c=40.34 ℃`、`vcc_v=3.2592 V`、`tx_bias_ma=22.68 mA`、`tx_power_dbm=+3.52 dBm`）；在内核 `765` 双寄存器互锁验证中，服务停止或守护进程被强制结束（`kill -9`）后均在 2 秒内硬件关断光发射（`dtx_tx_cfg=0x00000037`、`tx_bias_ma=1.75 mA`、`tx_power_dbm=-22.76 dBm`）。
- **已核实的边界**：本次测试现场未接入物理下行 FTTR 从光猫（`pon_abs=1`、`rx_power_dbm=-40.00 dBm`、`onu_online=0`），从光猫注册上线、OMCI 业务下发及下行流量互通尚未实机验证。
