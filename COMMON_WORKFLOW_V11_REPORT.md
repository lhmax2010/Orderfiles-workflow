# Common Orderfile Workflow v1.1 本地验收报告

**GStreamer 两路 preflight 与共享 Baseline 已通过。** 1 次 Baseline GBS 生成 32 个二进制 RPM，产品闭包采用其中 3 个子包。4 个目标部署身份通过。产品 QEMU 的 TRAIN 和 HELD_OUT 各 1 个进程，分别输出 512 字节并匹配预期摘要。

v1.1 以 `2e8e788` 为基线。现场入口为 `selftest → bootstrap → preflight`。VD 的架构、工具链和实际安装变体仍待内网试点确认。

| 验收项 | 实测证据与适用范围 |
|---|---|
| 从源码普通构建 | GStreamer 原始 spec 构建成功。一个源码包同时构建 core 和 plugins-base，产出 32 个二进制 RPM，Meson 数据库含 1,304 条编译命令。 |
| 冻结与离线重建 | GStreamer 普通构建 guest 内的 409 个 RPM 按 NEVRA、SIGMD5 和文件摘要锁定，另收录一个与站点清单匹配的 compiler-rt RPM。锁定实际 buildconf、两个原始构建仓的 repomd 和新仓元数据。R5 独立留存 worker 复核了 154 个 RPM。 |
| 观测与等价性 | 检查每个声明目标的 pre-strip ELF 和目标子包完整未压缩 cpio 负载。仅允许有两侧构建时间窗口证明的 RPM_CPIO_MTIME_ONLY。ELF、Build ID、调试路径及其他负载字节变化仍阻断。 |
| 安装闭包 | 通过 QEMU、bwrap 和 guest RPM 执行离线事务。已验证 R5 打包库的真实负载和替换拒绝。GStreamer 已解析 104 个安装 RPM。bwrap 和 uidmap 委派 65,536 个 UID/GID 后发起完整 RPM 事务。最终根中 10 个包的 16 项非 root 属组及 4 个目标库字节通过。安装库存与 104 个选定包一致。 |
| armv7l | R5 的 libglib、libgio 两个 kdbus 目标及普通 libgmodule、libgobject 共四项部署绑定通过。已剥除属性时从经过身份绑定的 pre-strip ELF 取证。缺失原始属性、属性不同、替换链接 ELF 三项变异均拒绝。 |
| 路线和工具链 | 识别实际编译器和链接器、工具字节、版本、ELF 架构及禁用的 LTO/ICF 设置。G 还要通过 bare-entry 引用探针。N 要求匹配的 Clang、profdata 与 compiler-rt。非 LLD 拒绝两路。 |
| aarch64 | 通用 ELF/同闭包能力沿用 v1 探针。产品 veneer/thunk、BTI/PAC、.eh_frame 及产品全流程均为 NOT_VALIDATED。 |
| 固定语义回归 | 五个成功 case 各五份语义文件，合计 25 份，与 v1 逐字节相同。工具和输入摘要一致。libphonenumber Temporal 完整 15 条拒绝身份及分类与 v1 一致。 |
| Python | 本会话 3.10 和 3.11 各通过 81 项自检，零跳过。本次每个解释器另通过 29 个真实固定输入负例。另运行六项独立评审、部署和排除资产检查，以及 bootstrap 与 ARM 属性变异。 |
| 设备与性能 | 两者均为 NOT_MEASURED。 |

## GStreamer 双路线验收

公开 Unified Toolchain 快照为 `20261209.132643`，配套 Base Toolchain 为 `20261208.114415`。源码 RPM 大小 44,695,963 字节，SHA256 为 `fe29431ab20a5643dbc5c0ce7cf427f92b7bd04f32ee5b792e15ae30e8118a19`。源仓和两个构建仓的完整 repomd 摘要随[快照及盲接入回执](evidence/workflow-v11/GSTREAMER.json)交付。执行时使用从六个原始成员导入的干净 Git checkout、gbs.conf、包描述与站点工具清单。

首轮普通构建的 GBS Git 源码模式覆盖了 Source0，产品补丁在 %prep 失败。保留首次命令、源码摘要和日志后，使用 GBS tar 模式按六个原始成员逐项验证，从新 scratch 重启 bootstrap。两次普通 GBS 均使用原 spec。普通构建日志识别到 Clang 与 LLD 22.1.8，属于此次公开产品的实测结果。

GStreamer 的两套 workload 在三个构建臂共用 GST_REGISTRY_FORK=no。独立主机探针使用冷 registry，每个场景均为一个进程、四个目标提供者，TRAIN 和 HELD_OUT 各输出 512 字节且与原 oracle 摘要一致。本次主机复测中两个场景各自创建了独立 registry 文件。产品 QEMU 刷写需要独立验收。

| GBS 构建 | 实际次数 | 结果 |
|---|---:|---|
| 普通 | 2 | 首次 %prep 失败，修复重试成功，产出 32 个 RPM。 |
| 观测 | 2 | 两次均完成打包。修复重试复核原始源码、命令、32 个普通 RPM 和冻结闭包，无普通重建。 |
| Baseline | 1 | 32 个二进制 RPM，两个场景 oracle 均通过。 |
| 两路 Training | 2 | G/N 各一次 GBS，均通过，零重试。 |
| 两路 Release | 0 | 本会话止于 generate。 |

最终观测记录 1,375 条编译命令，四个目标链接无 ICF，bare-entry 探针通过。两个核心库和两个插件的 pre-strip ELF 全部逐字节相同。逐字节遍历未压缩 newc 归档后，确认负载差异只落在成员 mtime 字段。gstreamer 有 22 处，gst-plugins-base 有 50 处，gstreamer-utils 有 5 处。每个普通与观测归档的 SHA256 均已登记。普通构建和观测构建均已使用一次修复重试。本轮从留存证据重进，未新增这两类 GBS 构建。

| 产品输出 | TRAIN | HELD_OUT |
|---|---|---|
| 4 KiB 静态代码页（A/G/N） | NOT_MEASURED | NOT_MEASURED |
| G/N 落位率、排除分类与回退原因 | NOT_MEASURED | NOT_MEASURED |

G、N Release RPM 清单均为空。两路各生成三个 DSO 的候选名单，核心库回退至 Baseline。设备和性能保持 NOT_MEASURED。本轮每个变化值均落在它所属构建的窗口内。普通构建为 2026-12-11 05:37:40 至 05:48:45 UTC，最终观测为 05:56:05 至 06:02:22 UTC。对真实归档分别改动 mode、filesize、内容或将时间移到窗口之外，四项均拒绝；首轮改变 .GCC.command.line 的 ELF 也再次被拒绝。

## 私有安装事务与 preflight

初次检查时执行环境尚无 uidmap。随后确认 uidmap 已安装，同一账户实际取得了完整 subordinate 映射。先由 unshare 建 user namespace 再运行 bwrap 的路径被宿主拒绝。改用 bwrap 的 --userns-block-fd 接口，由 newuidmap/newgidmap 向 bwrap 创建的命名空间写入委派范围。在原隔离策略下，guest RPM 对 104 个选定包发起一次完整事务。日志记录 80 次 execv 和 80 次对应的 waitpid，全部退出 127，RPM 返回 104。三个包在 %prein 阶段失败。

文件检查确认 /var/spool/mail 的属组对应产品 mail（GID 12）。失败根中四个目标库的 SHA256 均匹配原始 RPM 负载。产品脚本进入安装根后，宿主 ARM binfmt 登记的 /usr/bin/qemu-arm-binfmt 在该根内不存在；该登记使用 P 标志，无 F 标志。只读探针中直接启动已存在的 /bin/true 报 ENOENT，显式 QEMU 启动同一文件返回 0。完整事务验收失败后保留了现场，未运行后续阶段。

续跑在 RPM 的私有 chroot 内临时只读挂载冻结包中的 binfmt 启动器及站点锁定的 QEMU。首个事务中 83 个原始外部脚本全部成功，清理空挂载点时遇到产品 /usr/bin 的 0555 权限。修复后在新根重新安装，83 份 execv/waitpid 记录完整且退出码均为 0，RPM 返回 0。两个临时挂载点均已清除，目录模式恢复为 0555。两次安装均使用留存 RPM。

前一会话的双路线 preflight 同时报告资源和部署身份问题。当时 NVMe 可用 131.92 GiB，内存 14.72 GiB，I/O PSI full avg60 为 87.41（上限 20）。逐库核验中，核心 libgstreamer 通过无 Build ID 的 stock 身份证明。libgstaudio、libgstaudiotestsrc 和 libgstaudioconvert 的部署 .dynamic 有变化，链接 ELF 的 DT_RUNPATH 涉及 Meson 子项目的多级相对路径。现有已验证构建目录无法证明每个分量。该门禁阻断了 Baseline，即使资源随后恢复，也需要先证明这三项部署身份。该次运行的两个产品 oracle 均为 NOT_RUN。

## GStreamer Baseline 实测

部署证明绑定了目标输出、实际链接 argv 和 Meson 记录的构建目录。下列目录均以同一 worker 的 Meson build 为根。每一项均存在，在对应目标的 -rpath 操作数中按相同次序出现。部署 ELF 没有 RPATH/RUNPATH，.dynamic 的地址、大小及其他条目逐项匹配，每个目标均增加一个符合规则的 DT_NULL。

- libgstaudio-1.0.so.0 → ‘subprojects/gst-plugins-base/gst-libs/gst/tag’, ‘subprojects/gstreamer/libs/gst/base’, ‘subprojects/gstreamer/gst’。
- libgstaudioconvert.so → ‘subprojects/gst-plugins-base/gst-libs/gst/audio’, ‘subprojects/gst-plugins-base/gst-libs/gst/tag’, ‘subprojects/gstreamer/libs/gst/base’, ‘subprojects/gstreamer/gst’。
- libgstaudiotestsrc.so → ‘subprojects/gst-plugins-base/gst-libs/gst/audio’, ‘subprojects/gst-plugins-base/gst-libs/gst/tag’, ‘subprojects/gstreamer/libs/gst/base’, ‘subprojects/gstreamer/gst’。

每个库的三类真实变异均被拒绝，共 9 次。核心 libgstreamer 的身份独立通过。Baseline 首次在进入 GBS 前发现冻结回执调用缺少导入。修复后唯一一次 GBS 成功。核心库的 5 个薄归档 Map 成员通过归档和对象的 reproduce 摘要、成员清单及编译记录绑定。后处理修复在留存 worker 上复验，两个场景均使用 GST_REGISTRY_FORK=no 和新建的私有 registry。

| 资源检查 | 采样次数 | 等锁及采样秒数 | 每次采样（磁盘 GiB / 内存 GiB / PSI full avg60） |
|---|---:|---:|---|
| preflight | 2 | 300.001 | 127.91 / 13.50 / 0.42，127.75 / 14.53 / 0.93 |
| Baseline 进入 GBS 前中断 | 2 | 300.001 | 127.75 / 14.51 / 0.93，127.74 / 14.25 / 1.36 |
| Baseline 构建前 | 2 | 300.001 | 127.74 / 14.21 / 7.45，127.74 / 14.57 / 0.57 |

## 产品训练、采集与名单生成

沿用已验收的 Baseline。G、N 各构建一次，113 个实际插桩对象与该路线的四组 Baseline 对象相符。各有 228 条辅助链接记录通过参数核验，未选变体数为 0。四次产品 QEMU 运行均使用私有冷 registry 和 GST_REGISTRY_FORK=no；每次均有 1 个进程、4 个已验证的提供者，stdout 摘要及逐 PID 刷写通过。

| DSO | G 观测 TRAIN / HELD_OUT | N 观测 TRAIN / HELD_OUT | G / N 发出 | 排除（两路） | 名称集合 Jaccard |
|---|---:|---:|---:|---|---:|
| libgstreamer-1.0.so.0 | 1009 / 1008 | 1001 / 999 | 0 / 0 | 分类前整库回退，比例未产生 | 无名单 |
| libgstaudio-1.0.so.0 | 68 / 72 | 68 / 72 | 68 / 68 | 全部 INCLUDED，0% | 68/68 |
| libgstaudioconvert.so | 17 / 17 | 17 / 17 | 17 / 17 | 全部 INCLUDED，0% | 17/17 |
| libgstaudiotestsrc.so | 20 / 6 | 20 / 6 | 20 / 20 | 全部 INCLUDED，0% | 20/20 |

G 采集计数为去重的入口偏移，N 为去重的 Temporal trace 名称。生成器仅消费 TRAIN。包描述关闭 exclude-and-record，非 inline 门限为 2%。核心库两路均在生成时触发 `Release ET_REL differs from captured closure`，未签发名单和逐身份分类。其余三个 DSO 按 DSO 和符号名汇总，交集 / 并集为 105/105。Jaccard 衡量名称集合，序位不参与计算。

## 框架缺口与交付边界

- 源码包成员 checkout 会触发 GBS 的 Git 源码重打包。增加由成员摘要驱动的 tar 模式，修复后首个产品普通构建成功。
- 初次观测将产品编译器别名解析到通用 clang 路径。四个 pre-strip ELF 的 .GCC.command.line 均记录了不同参数。恢复原 argv[0] 并核对实际工具字节，按普通构建检查点从 bootstrap 重进。告警及失败负载未归一化。
- 构建 guest 闭包可缺少安装时间依赖。生成冻结仓时，以普通构建用过的仓元数据解析额外 RPM，核对其 SHA256 并区分构建与安装依赖。
- 原运行时依赖求解按遍历顺序检查多提供者，过早拒绝了 /usr/bin/fgrep。先求出所有必需依赖后，grep 与 toybox 确认均在闭包内。多个未被必需依赖覆盖的可选提供者仍阻断。
- 原 RPM 预演使用单 ID 的 user namespace，无法赋予非 root 产品属组。安装改用保留 subordinate 映射的隔离环境，记录并检查原始脚本事务退出结果。缺少映射时返回 NO-GO。
- 自带自检使用真实主机 LLD 的 ELF、Map 和 reproduce，以及本地生成的 RPM 负例。需要私有历史产品产物的测试驱动随包提供，原始产物留在现场。
- 冻结仓支持已实际验证的 SHA256 RPM-MD / gzip primary 元数据。缺少 RPM 字节、未获准的工具或无法唯一解析的安装依赖均阻断。
- 独立交付树的载荷清单见 RELEASE_MANIFEST.json。用只读挂载、独立网络命名空间、屏蔽本机产品工作区，仅提供批准工具和工具清单，本会话 Python 3.10、3.11 各通过 81 项自检，跳过 0 项。本会话使用留存输入复算了 25 份语义文件及 15 条拒绝记录，并核对 R5 四对真实 ELF 的部署身份和 pre-strip 属性。
- 交付目录包含许可说明、RELEASE_MANIFEST 和 SHA256SUMS。项目代码的对外分发授权仍待确认。
