# Common Orderfile Workflow v1 验收报告

**整体状态为部分验收。** 固定输入的兼容性、真实 GLib 的两路采集和生成、原生链接作用域以及 AArch64 Entry 最小闭包均有实测。指定快照的 GStreamer 停在 preflight，尚无该产品的 Release RPM 或静态页统计。内网 VD 架构未知。ClineSR 可以离线执行准入和保存拒绝原因，产品推广仍需完成盲接入。

## 固定输入与评审

使用 7dc5d6f 重新生成参照，两侧采用相同输入和工具字节。每条成功路线比较 native.order、release.order、identity.tsv、coverage.json、identity-proofs.json，还核对 dependency-lock 的输入、工具和代码清单。路径、运行 UUID 和依赖锁的代码变动独立核对。下表中分子为已解析身份数，分母为观测身份数。逐文件 SHA256 和实际变化的模块名见[固定输入回执](evidence/workflow-v1/V2_REGRESSION.json)。

| 包 | G Entry | N Temporal |
|---|---|---|
| FFmpeg | 320/320，五份文件相同 | 313/325，五份文件相同 |
| Eina | 193/193，五份文件相同 | 197/208，五份文件相同 |
| libphonenumber | 211/211，233 个链接名，五份文件相同 | 两版均阻断，15 条拒绝记录及分类一致 |

Python 3.10、3.11 各通过 68 项单测和 29 项固定产物负例。另用真实产物核对六项评审条件，覆盖同闭包、语义文件漂移、辅助链接排序泄漏、重复 workload、重复加载与 Build ID 歧义，以及未获准的别名。GLib 有四个部署正例、六个部署变异和五个排除变异。对真实 kdbus 安装日志删去 rename 记录，两个扩展库均失去变体来源证明。

## 能力矩阵

| 能力 | 证据及边界 |
|---|---|
| 包描述及入口 | 六份 JSON 覆盖 FFmpeg、Eina、libphonenumber、普通 GLib、GLib kdbus、GStreamer。新包填写目标、变体、路径、策略和两套 workload；oracle 可用命令和外置 C/C++ 小程序。九个子命令具备独立状态和失败现场。 |
| GBS 注入及范围 | 同一个 RPM 宏调用插入暂存 spec 的 %build 起点。保留原产品 preamble、编译器参数和原始 spec 摘要。私有 ARM worker 实际运行 Baseline、G、N、Release 四种注入，共八次链接；每次一目标、一辅助 ELF。唯一排序参数只出现于目标 Release。实际 Baseline/Release 闭包含 13 项。通过整个新品种 GBS spec 生成双路 RPM 为 NOT_VALIDATED。 |
| 部署与变体 | 对身份变化逐项核对 seed 调用、处理顺序、Build ID note、分配节和 RUNPATH 删除。seed 使用构建日志佐证。对原产品无 Build ID 的四对 GLib ELF 验证分配节，后续目标链接注入 sha1 并登记。GLib 描述列全 ordinary、kdbus、symbolic 构建，Meson 安装顺序、重命名和实际 debuglink 供拆分相同指令字节的变体使用。证据不足阻断。 |
| 排除策略 | 默认关闭。开启时检查 ICF、证据分类和 2% 上限，限制可被排除的身份，并检查其 Release 放置。单个 DSO 回退保留原因及 Baseline 验证义务。 |
| QEMU 与插件 | 复用留存 GLib Training ELF，重新执行两路 TRAIN、HELD_OUT，共四次，各场景观察到四个目标提供者。G 排出 libgio 279、libglib 351、libgobject 241 个链接名，libgmodule 回退。N 排出 libgio 274、libglib 341、libgmodule 1 个链接名，libgobject 因 UNKNOWN 回退。结果来自重新采集，未由此声称完成一次新产品 GBS 发布。 |
| 进程与刷写 | 使用 PID、内核启动时刻、退出记录及逐 PID 原始文件，按已验证的加载 ELF 和 Build ID 归属。主机 GStreamer 的 scanner 和主进程可分别观测。缺少退出刷写、重复实例、插桩 fork 前缀未经独立刷写时拒绝。任意 fork/exec、卸载后重载与并存的同库实例不在已验收范围。 |
| armv7l | 保留 Thumb、EHABI、Thunk、ELF/Map 和属性门禁。已剥离产品若无法提供 preflight 要求的 .ARM.attributes，会返回 NO-GO；实测 R5 GLib 的打包 libglib 即遇此项。变体来源证据可独立核验，不能用它跳过属性门禁。 |
| aarch64 | 私有 Tizen worker 编译两个函数，QEMU Entry 生成 2/2，同闭包 LLD 重链接成功。AArch64 产品 Temporal、strip 转换、veneer/thunk、BTI/PAC、.eh_frame 均为 NOT_VALIDATED。架构专用验证不齐备时不产出产品 PASS。 |
| 静态页与 HELD_OUT | 重新编译外置 GLib oracle，独立执行两路两套采集，用留存的 R4 Baseline/Release 布局得到 16 行页统计。以 libgio 为例，TRAIN 在 G、N 布局均从 61 页变为 13 页；HELD_OUT 在 G 从 44 页变为 19 页，在 N 从 44 页变为 20 页。[逐目标页数和样本数](evidence/workflow-v1/GLIB_REPLAY.json)。实现按同一 trace 比较三种布局。HELD_OUT 只进入验证与报告。指定 GStreamer 产品上的三种布局和性能为 NOT_MEASURED。 |
| 设备与离线 | 支持本地 GBS 仓、工具哈希/版本、vendored Python 依赖、私有 bwrap/QEMU 根、双锁、按次资源检查。实现离线 RPM 预演及钩子文件备份/回退核对。device-sdb 采集和真实安装回退为 NOT_VALIDATED，设备阶段阻断。 |

## GStreamer 盲接入

指定的 20261203.094314 元数据将 core 和 plugins-base 归入同一个 gstreamer-1.24.11-42.src.rpm。源包应为 44,695,962 字节，SHA256 为 `883b66c63534fd4861af215df921c7526ccda669f091c7e3b480259bfb74c16a`。本次访问原公开地址返回 404。相邻两个公开快照同 NEVR，两个摘要均不匹配。重新从 preflight 运行，仍缺精确源码、离线构建仓和产品原生链接证据。GBS 构建 0 次，修复重试 0 次。[快照及场景回执](evidence/workflow-v1/GSTREAMER_ADMISSION.json)

| 场景 | 本机独立 workload 核验 | 指定产品 QEMU / G Release / N Release |
|---|---|---|
| TRAIN | GStreamer 1.24.2，audiotestsrc 与 audioconvert 经 tee 到 fakesink/fdsink，512 字节摘要匹配，2 PID、4 个提供者 | 未执行 |
| HELD_OUT | GStreamer 1.24.2，从固定 PCM 文件经 rawaudioparse，512 字节摘要匹配，2 PID、4 个提供者 | 未执行 |

盲接入发现插件需要逐 DSO 声明安装路径，已增加 install_path，并从 profile 加载和 preflight 重跑。冷启动 scanner 暴露 fork 与 exec 共用标记名，已拆分标记并重跑两套主机场景。插桩 fork 前缀仍缺独立刷写证明，保留为阻断。后续拿到精确 SRPM、配套仓、可核对的产品根/留存 worker 后，需从准入重新运行，分别给出两条 Release 和两套静态页结果。

## 使用限制与交付

源码 checkout、源码包和产品构建证据须由站点提供。两个二进制内容相同的变体仅凭 SONAME 无法区分。缺少原始闭包、库路径来源、静态 archive 成员对应的 TU 或真实工具版本时会阻断。支持的 schema 构建系统取值包含 Meson、CMake、Autotools 和 Make；尚未用四种系统各完成一次新包双路全流程。预检的跨 TU 同名数量基于保留的符号和 STT_FILE，可用于发现冲突，最终身份仍由逐 TU 和 ELF 证据决定。

独立目录包含执行器、完整包描述、workload、授权可随附的第三方组件及校验清单。上游软件包、SDK、媒体二进制、设备信息和私有日志由站点自行保管。项目代码的公开再分发授权仍待确认。执行步骤、证据留存和摘要格式见 [ClineSR 中文执行指南](CLINESR_GUIDE_CN.md)。
