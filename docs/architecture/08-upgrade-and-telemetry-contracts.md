# ZWRT 升级、签名与遥测接口契约

基线 302abdb480，Linux 7.3.8-r12。只支持既有单系统 G100P 213 MiB (1.0) / G100S 464 MiB (2.0)，kernel 窗口 15728640 B。不得改分区、供电、DDR 或引导程序。用户消息只用中文；接口字段与源码标识不是消息。

## 发行

唯一规范清单入口为 ota/latest.json 及同目录分离签名 ota/latest.json.sig（原始字节 usign 签名）。清单保持 schema="zwrt-ota-manifest/v1"，沿用 generated_at、channels.{stable,beta}（空频道为 null）与 boards 字段（v2.0.0 客户端自动忽略附加字段、无缝兼容，但不把旧程序的首跳视为已验签）；每个非空频道强制附加 release_sequence（正整数，2.0.1 为 201）、build_id（源码完整提交 ID）、expires_at（UTC Unix 秒整数）。ROM 公钥 usr/share/zte-ota/keys/release-current.pub。整包 <=64 MiB，清单 <=256 KiB，签名 <=4 KiB。镜像内 etc/zwrt_version、etc/zwrt_build、etc/zwrt_sequence 分别是一行版本、build_id 和十进制序号。

sysupgrade-<board>/ZWRT.release 为 UTF-8 JSON 对象，字段 schema="zwrt-release/v1", board（逗号格式）, compat_version, version, build_id, release_sequence, kernel_size, kernel_sha256, root_size, root_sha256；同目录 ZWRT.release.sig 验原文。两成员在最终 fwtool 元数据之前。在线必须验证已签名清单（latest.json + latest.json.sig 及 release_sequence/build_id/expires_at）和签名镜像，无 -F；本地结构硬错或验签失败返回 74，缺签名但结构正常返回 1，允许本地原生确认。开发版无公钥，绝不填充假钥。

## 交接

OTA 独占 /tmp/zte-ota/transaction.lock。交给原生 sysupgrade 前，原子写 /tmp/zte-ota/handoff.json (transaction_id, boot_id_before, target_version, target_build_id, release_sequence, image_sha256, keep_config)，目标为 /tmp/zte-ota/firmware.bin。正式写入前由平台再次绑定实际板型、镜像和计划。新 rootfs_data 原始 UBIFS 根目录 .zwrt/upgrade-receipt.json 对应 /overlay/.zwrt/upgrade-receipt.json，含以上字段和 backup_verified 布尔值；不保留用户配置也要写。首次引导需独立确认配置恢复标记，检查新 boot_id、ROM 版本及构建、真实挂载和管理面；不可把 HTTP 成功视为已升级。失败留在内存管理环境不等同断电回退。

## 遥测

SHM v4 固定 3224 B，原 offload 仍为软硬合计。前台租约 15000 ms，有人查看才生产 /var/run/zte-home-stats.json (<=16384 B)，schema=1、sample_mono_ms、conntrack:{total,hw,sw,normal,complete}、apps:{available,total_apps,clients,apps:[...]}。硬件优先、每连接仅计一次。首页 zte.pon.home 中 npu.conntrack_hw、conntrack_sw、conntrack_total、hw_flow_pct 为连接数口径；无效为 null。apps 为上述对象；update_summary 含 available、current_version、build_id、boot_id、phase、transaction_id、latest_version、update_available。禁止普通轮询调用 Shell。
只读 offload_summary 节点单行 key=value，version=1 ready=1 generation=N zcam_used=N zcam_capacity=N。缺失或无效不得回退整表读取。
