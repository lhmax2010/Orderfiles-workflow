# ClineSR 内网执行指南 · Common Orderfile Workflow v1.2

起点是干净的产品源码 Git checkout、站点 GBS 环境及 gbs.conf。另准备站点工具清单和一份包描述。先运行 selftest，再从 bootstrap 开始。VD 的架构、编译器、链接器、strip 行为和已安装变体都要从试点取证。

## 1. 获取并校验

从批准的镜像或离线介质取得独立交付树。交付消息通过已认证的带外渠道单独提供 `SHA256SUMS` 的摘要和对应提交号。一行格式为 `SHA256SUMS <64位hex> commit <40位hex>`，两个值均为小写十六进制。已有克隆时核对提交号。离线传输时向交付方核对介质对应的提交号，再用消息中的摘要检验库存。

```sh
read -r label approved_sum keyword approved_commit < "$APPROVED_RELEASE_MESSAGE"
test "$label" = SHA256SUMS && test "$keyword" = commit || exit 1
if test -e .git; then
  test "$(git rev-parse HEAD)" = "$approved_commit" || exit 1
fi
python3.11 -B tools/release_v12.py --check --expected-sha256 "$approved_sum"
```

## 2. 站点准备

从[站点配置样例](workflow/v1/site.example.json)复制私有 site.json，填入当前 GBS profile、候选架构和两个实际共享锁。guest BUILD 根、libdir 和 RPM 架构后缀可以省略，由普通构建发现；如额外声明则须完全一致。站点给出允许使用的编译器、链接器及别名，host 和 guest 工具的批准版本与 SHA256 分别填写。可从配套工具 RPM 核对 guest 文件摘要。版本样例应全部替换成本站值。普通构建实际使用的工具和 ELF 架构还会独立核实。compiler-rt 提供版本、RPM 摘要及其中 profile 静态库的路径和摘要。

| 清单 | 输入 |
| --- | --- |
| 自检最小清单 | 站点 tools 只登记 host LLD 及其版本和 SHA256，并设置 ORDERFILE_LLD。系统提供 cc、ar、objcopy、readelf、rpm、rpmbuild、基础 shell 命令、Python 3.10/3.11 和已锁定的 wheel。站点还须填 guest_lld 与 guest_compilers 的版本、绝对 guest 路径和 SHA256。该阶段只检查 guest 声明的形状。RPM 临时目录由站点声明，且必须可写。 |
| G/N 双路构建完整清单 | 在最小清单上加 host Clang、llvm-profdata、llvm-objdump、readelf、按采集和原生 Map 要求批准的 QEMU，以及 GBS、配置、RPM 仓、bwrap 和 guest binfmt。冻结 guest 编译器和 LLD 的实际文件、运行库、compiler-rt RPM 和 profile 静态库。还需各路线 workload 与候选设备或 QEMU 环境。 |

所有动态链接工具都需要匹配架构的解释器和运行库。尤其核对 llvm-profdata、llvm-objdump、Clang、LLD 的 LLVM 共享库，以及 readelf、QEMU 等工具的 DT_NEEDED。站点批准的运行环境必须能实际运行每个已登记工具的 `--version`。若 loader 返回 127，selftest 会同时列出工具与 loader 报告的缺库名。guest 编译器与动态库从冻结 RPM 取证，勿拿 host 库代替。以下在独立临时目录操作，校验文件来自已批准的冻结仓清单。

```sh
sha256sum -c "$GUEST_RPM_SHA256SUMS"
mkdir -p "$OFFLINE_GUEST_ROOT"
for rpm in "$GUEST_COMPILER_RPM" "$GUEST_LINKER_RPM" "$GUEST_LLVM_LIBS_RPM" \
           "$GUEST_PROFDATA_RPM" "$GUEST_OBJDUMP_RPM" "$COMPILER_RT_RPM"; do
  rpm --define "_tmppath ${ORDERFILE_RPM_TMPDIR:-$ORDERFILE_SCRATCH/rpm-tmp}" -K "$rpm" || exit
  (cd "$OFFLINE_GUEST_ROOT" && rpm2cpio "$rpm" | cpio -idm --no-absolute-filenames) || exit
done
(cd "$OFFLINE_GUEST_ROOT" && sha256sum -c "$APPROVED_GUEST_FILE_SUMS")
readelf -Wl "$OFFLINE_GUEST_ROOT/usr/bin/clang"
readelf -Wd "$OFFLINE_GUEST_ROOT/usr/bin/clang"
readelf -Wd "$OFFLINE_GUEST_ROOT/usr/bin/llvm-profdata"
```

对照 PT_INTERP 和每一项 DT_NEEDED，确认库由同一冻结仓提供且在 guest 中可解析。若工具拆分出独立 RPM，把它和每个依赖库追加到上述解包清单。文件摘要清单须覆盖实际 ELF、其运行库以及 compiler-rt 的 profile archive。

首轮普通构建使用 gbs.conf 原配置的仓。使用内网镜像时由 ClineSR 在内网执行，外部审核端只需读取脱敏结果。配置按 heavy-stage、host-gbs 排列两把现有共享锁。preflight 和每次 GBS 都在锁内检查可用空间 ≥50 GiB、MemAvailable ≥10 GiB 和 I/O PSI full avg60 ≤20，磁盘不足立即 NO-GO。内存或 PSI 不达标时保持阻塞，连续两次达标才放行。采样间隔为 300 秒；锁等待时长、逐次读数和总等待时长保存在 resource-wait.json。私有 scratch 要能容纳多个独立 worker。

普通 worker 的实际 RPM 身份（NEVRA 和 SIGMD5）、RPM 字节和 buildconf 同时锁定。安装闭包中额外需要的 RPM 只能取自本次普通构建的仓元数据并记录 SHA256。观测与后续构建仅使用冻结的本地仓。

自检先在私有目录准备下列文件。环境中的批准摘要和版本分别取自交付消息与站点的工具批准清单。自检的最小清单只登记主机 LLD 和 guest LLD，可将下列段落复制到 shell。完整构建用 `workflow/v1/site.example.json` 补齐工具、工作目录、GBS 和锁，guest 编译器按实际情况填写。GStreamer 示例使用从同一 SRPM 导入的六个原始成员。

```sh
export ORDERFILE_ASSETS="$PWD"
export ORDERFILE_SITE="$PRIVATE_SITE/site.json"
export ORDERFILE_SCRATCH="$PRIVATE_SITE/scratch"
export ORDERFILE_RPM_TMPDIR="$ORDERFILE_SCRATCH/rpm-tmp"
mkdir -p "$ORDERFILE_RPM_TMPDIR"
export ORDERFILE_PYELFTOOLS_WHEEL="$APPROVED_WHEEL"
export ORDERFILE_LLD="$APPROVED_HOST_LLD"
cat > "$ORDERFILE_SITE" <<JSON
{
  "rpm_tmpdir": "$ORDERFILE_RPM_TMPDIR",
  "tools": {"lld": {"version": "$APPROVED_HOST_LLD_VERSION", "sha256": "$APPROVED_HOST_LLD_SHA256"}},
  "guest_lld": {"path": "$APPROVED_GUEST_LLD_PATH", "version": "$APPROVED_GUEST_LLD_VERSION",
                "sha256": "$APPROVED_GUEST_LLD_SHA256"},
  "guest_compilers": {}
}
JSON
python3.11 -B orderfile-workflow selftest --site "$ORDERFILE_SITE"
```

`rpm_tmpdir` 须为无空白和百分号的绝对路径。主机直接运行 RPM 时使用此目录，未单独设置时使用 `ORDERFILE_SCRATCH/rpm-tmp`。参考 Tizen 适配器须声明设备侧的 `rpm_tmpdir`。目录只需在安装、升级或卸载的 root 窗口内存在且可写。查询和校验 RPM 沿用当前账户的执行环境。

selftest 校验站点清单内真实 host 工具的版本和字节、guest 工具清单字段、锁定的 Python 依赖与基础包示例并运行自带单测。v1.2 发行验收另核对设备样例。自检需要 host cc、objcopy、rpmbuild、rpm 及支持主机架构的真实 LLD。自检使用临时夹具，不需要任何产品源码或产品 RPM。compiler-rt 的批准摘要可以只写入清单，对应 RPM 在冻结仓中按摘要查找。跳过任何一个测试也会 NO-GO。guest 工具实际字节由 bootstrap 在 worker 内核验。

ASSETS 下的文件按描述文件中的相对路径读取。仓外添加夹具时可将 workload 目录复制到私有 assets 根。FFmpeg 的 H.264 夹具在本地生成，运行 `workflow/v1/make-media.sh "$ORDERFILE_ASSETS"`。脚本要求目标文件尚未存在，最后核对两个固定哈希。v1-held-out 使用独立测试图案。开发用历史二进制媒体没有随独立交付树分发。

## 3. 只写包描述和 workload

从完整的 [GStreamer 描述](workflow/v1/profiles/gstreamer.json) 或 [GLib kdbus 描述](workflow/v1/profiles/glib-kdbus.json) 复制，按 [JSON Schema](workflow/v1/package.schema.json) 修改。普通 GLib、FFmpeg、Eina 和 libphonenumber 也有现成描述。

| 字段 | 取值和核对依据 |
|---|---|
| package、spec、build_system | 填源码包名、checkout 内 spec 相对路径、meson/cmake/autotools/make。实际构建使用原有 GBS/spec 命令。 |
| architecture、collection | 从产品 ELF 和 GBS profile 确定架构。已实测 QEMU ARM 和主机原生采集。带屏 device-sdb 使用 v1.2 的私有站点适配器。VD 架构需内网摸底。 |
| targets | 每个目标列 SONAME、各变体名、相对 guest BUILD 根的实际链接输出匹配规则和 installed_variant。可以逐目标给出 install_path，例如 usr/lib/gstreamer-1.0 下的插件。 |
| workloads | TRAIN 与 HELD_OUT 各声明 argv、输入文件及摘要、重复次数、stdout 校验方式。argv 直接执行，输入在私有根的 {assets} 下。基线对照适合确定性输出，已知输出可固定摘要。 |
| workload_setup | 如需小型 oracle，可用命令数组在独立 SDK 根编译，输入文件逐个锁定摘要，输出在 /of-tools。所有阶段复用 Baseline 生成的相同工具字节。 |
| policy | 默认模板关闭 exclude_and_record。显式开启后，非 INLINE_ONLY 的排除上限为观测身份数的 2%，可进一步收紧；UNKNOWN 或 ICF 阻断。strict_total_limit、alias_groups、comdat_prevailing 默认开启，关闭须在包描述的 policy 中显式设为 false。别名组与唯一存活 COMDAT 仍须有实际证据。严格模式将 INLINE_ONLY 一并计入总量。 |
| product_build_id_stock | 仅为明确证实缺少 Build ID 的目标登记。以 SONAME 为键，值包含 build_id: null 和 packaged（已安装的原版 ELF 的 path 与 sha256）。也可在私有站点登记同名字段，两处同时登记须一致。 |
| source_rpm_sha256 | 固定快照登记 SRPM 整体摘要。可用 source_members 列出导入 Git 的全部 packaging 文件路径和 SHA256，bootstrap 会逐个验证并使用 GBS tar 源码模式。仅登记整包摘要时需提供 ORDERFILE_SOURCE_RPM。 |

**GStreamer 示例。** 单一源码包生成核心和 plugins-base。填写四个目标，其中两个是动态加载的插件。TRAIN 用 audiotestsrc 与 audioconvert 产生固定 PCM，并经 tee 同时送往 fakesink 和 fdsink。HELD_OUT 从独立的 s16le 文件经 rawaudioparse 读取。两者均校验 512 字节输出。两套 workload 均设置 GST_REGISTRY_FORK=no，冷 registry 在主进程内扫描。真实主机探针在两种输入下均只观察到一个进程，且与原 oracle 字节相同。QEMU 产品验证见 v1.1 报告。[完整包描述](workflow/v1/profiles/gstreamer.json)

**GLib 示例。** libgio、libglib 有普通和 kdbus 两个构建输出，kdbus 描述选择 _build_kdbus，另两个 DSO 使用普通输出。描述同时登记 _build_symbolic 和其余未选变体；检查实际 Meson 安装日志、改名和打包库的 debuglink 可区分代码相同的变体。workload_setup 编译外置 C oracle 与 GSettings schema；TRAIN 的两个输入文件和 HELD_OUT 返回文本均有固定摘要。站点 runpath_dirs 应只列从产品构建证据核实的目录，例如这份 GLib 构建中的 glib、gio、gobject、gmodule。如实际产品使用普通库，选择相应的普通描述。[kdbus 完整描述](workflow/v1/profiles/glib-kdbus.json) · [普通 GLib 描述](workflow/v1/profiles/glib.json)

## 4. 从准入到报告

每条命令独立记录状态。以下循环要求上一步成功才继续。中途恢复时从失败的子命令开始，并使用相同的 profile、scratch 和站点输入。

```sh
profile=workflow/v1/profiles/gstreamer.json
for stage in bootstrap preflight baseline train collect generate release validate report; do
  python3.11 -B orderfile-workflow "$stage" --profile "$profile" --route both || break
done
python3.11 -B orderfile-workflow summary --profile "$profile" --route both
```

| 阶段 | 验收与停止条件 |
|---|---|
| bootstrap | 用原始 spec 普通构建，按实际 guest RPM 的 NEVRA/SIGMD5 冻结依赖及 buildconf，再用冻结仓做观测构建。目标 pre-strip ELF 必须逐字节相同。目标 RPM 负载按下述构建窗口判据裁定。目标安装在带 RPM 数据库的私有根并与原始负载逐字节比较。成功后同一运行自动继承私有路径。可选 image_root 也须通过负载核对。 |
| preflight | 工具 SHA/版本、Clang/LLD、目标架构、GBS 配置、资源、安装变体、strip 证据、经部署身份绑定的 pre-strip ARM 属性、部署 ELF 保留时的属性字节、LTO/ICF 和原生闭包齐备。检查跨 TU 的 local function 重名规模。按 reasons 逐项处理 NO-GO。N 的工具不齐时，可用 --route entry 单独核对 G 的准入。 |
| baseline | 两路共用 Baseline。收齐 RPM、原生链接、TU、安装身份及两套 workload 的输出。目标需要补 Build ID 时先验证明确的原版收据与 ELF，随后在目标链接注入 sha1，产物登记 PRODUCT_BUILD_ID_INJECTED。 |
| train | 两路独立构建。仅对已绑定到目标的 Baseline 对象插桩，核对实际对象和链接记录。任一目标没有编译证据即停。 |
| collect | 核对 stdout、进程启动与退出身份、加载模块的 SONAME/字节/Build ID、Entry drop 或 Temporal trace 完整性。TRAIN 与 HELD_OUT 分开保存。重复实例、不明进程或缺失输出即停。 |
| generate | 仅消费 TRAIN。逐 DSO 检查两次生成、独立 TU/Map/ELF 身份和排除门禁。单个失败可选择 Baseline，所有目标均失败则阻断。 |
| release | 从原产品源码重链接，只对声明且通过的变体传排序参数。记录所有包装器调用，核对真实日志和产物。为每个已排序变体保存三个策略值及目标 manifest、名单和命名证明的摘要，validate 再核对实际记录。辅助链接带排序或未选变体改变即停。 |
| validate | 检查去除唯一 order 后的 LLD 参数及输入哈希、实际排名、ABI、段、部署 ELF、两套 workload，以及 ARMv7l 的指令状态、Thunk 和 EHABI。未排序目标必须保持 Baseline 字节。AArch64 的专用门禁会给出 NOT_VALIDATED。 |
| report | 分别列 TRAIN、HELD_OUT 的已知身份数及文件页数。两条报告都通过后，COMPARISON.json 在同一 trace 的 Baseline spans 上计算三种布局。私有 PRODUCT_REPORT.json 汇总两路 Release RPM 与摘要、按目标的落位和排除或回退原因，以及分场景的 4 KiB 页数。静态页数不能替代设备性能数据。 |

**bootstrap 等价性**。逐目标核对全部 pre-strip ELF，再逐子包核对完整未压缩 cpio。负载相同直接通过。若出现差异，仅当 newc 头的 `c_mtime`（字节区间 `[46,54)`）发生数值变化、其余所有字节相同，且每个旧值和新值分别处于对应 GBS 日志中同一 spec 的唯一 UTC started/finished 闭区间内，才登记 `RPM_CPIO_MTIME_ONLY`。私有 equivalence.json 记录两个日志摘要、窗口、原始负载摘要和每个子包的变化数。缺少可核对的窗口、mode/size/内容改变，或任一目标 ELF 改变，均为 NO-GO。保留原始 RPM 宏与构建环境。

**Build ID 偏离**。例如在私有站点登记 `"product_build_id_stock": {"libexample.so.1": {"build_id": null, "packaged": {"path": "/srv/orderfile/private/stock/libexample.so.1", "sha256": "实际摘要"}}}`。需要注入时缺少证据、摘要不符或 ELF 本身已有 Build ID 均为 NO-GO。普通构建的打包 ELF 要与 stock 逐字节相同。A 仅允许新增约定的 Build ID 参数及 Map 和依赖旁路输出，完整链接闭包按规范路径逐项比较 SHA256，含归档成员。A 检查新增节、其余分配节大小和函数身份。G/N 插桩和 Release 均须验证与 A 使用同一注入参数并核对输出 Build ID。注入后四项证明是强制门禁。

留存的普通和观测构建均已完成时，可以在同一 checkout、站点配置和运行目录中从等价评估重进。下列入口从私有状态定位两次构建并重新核实来源，不启动 GBS：

```sh
python3.11 -B orderfile-workflow bootstrap --reevaluate --profile "$profile" --route both
```

安装前可运行 `unshare --user --map-auto --map-root-user sh -c 'cat /proc/self/uid_map /proc/self/gid_map'` 检查本执行账户的实际映射。两份表均应覆盖 RPM 的实际用户和组。安装事务使用 bwrap 自身的 user namespace、getsubids 和 newuidmap/newgidmap，保持网络及挂载隔离。缺少映射助手时保留现场并停在 installed_root。成功事务需核对 RPM 退出状态、逐个外部脚本的 execv/waitpid 与退出码、实际非 root 属组及目标库负载。当宿主 binfmt 使用按路径查找的解释器时，RPM chroot 内也须能启动 guest 子进程。框架按真实 RPM ELF 的 magic 和 mask 匹配 binfmt 登记。对按路径启动的 GBS QEMU（P 标志），事务期间只读挂载冻结包校验过的启动器和站点锁定的 QEMU，同时为 chroot 提供独立的 /dev 和 /proc。安装完成后移除两个挂载点并恢复产品目录权限。若脚本报 127，保留失败根、binfmt 登记和事务日志，在只读根中对比直接及显式 QEMU 启动同一无副作用命令的结果。完整事务失败即停止，不向 Baseline 传递局部安装的 ELF。私有目录的 closure.json、transaction.json、transaction.log 和 installation.json 分别记录进展；在事务启动前阻断时不会产生完成回执。

构建注入在私有 checkout 唯一的 %build 行后放置一个统一 RPM 宏调用。原始 spec 和暂存 spec 均留摘要。这样保留了 Tizen 的 set_build_flags 等产品 preamble。宏在私有 worker 放置编译器和 LLD 包装器。绝对路径硬编码导致绕开包装器、多个无法区分的 %build 段、缺失 depfile、无法绑定的静态 archive 成员，都会造成阻断，需保留现场登记框架缺口。

## 5. 失败、回退与设备边界

记录 state.json 里的 attempt 目录。保留私有构建命令、spec、GBS 日志、RPM、worker、编译命令/depfile、原生 Map/ELF/reproduce、加载器日志和逐 PID 原始 profile。核对 generation 的依赖锁和 rejection/exclusion-decision 回执。失败尝试另目录保留。实际构建失败后，先形成与日志对应的修复说明，再用相同阶段及 `--repair-note 修复说明文件` 重试，最多一次。资源或锁等待不消耗 GBS 构建尝试。只修复观测包装器时，在相同 scratch 用 bootstrap 和修复回执重新进入。执行器会重新核对普通构建的源码提交、原 spec、完整命令及 GBS 配置、留存 ELF、冻结仓和 guest 数据库，登记复用的普通构建检查点，并单独计数观测重试。验证不通过保持 Baseline。保留的旧报告结合当前 state.json 使用。

bootstrap 的安装事务在断网的 bwrap 私有根内用 QEMU 执行 guest RPM，并保留 transaction.log。站点须能在私有命名空间映射 RPM 中的实际用户和组。非 root 执行需要 newuidmap、newgidmap 和获分配的 subordinate UID/GID 范围。脚本失败、提供者有歧义、安装数据库或目标库字节不符都会阻断。可选 image_root 必须是离线镜像根并通过相同的实际 RPM 负载核对。

设备侧禁止运行 `rpm --test`。Tizen 的 RPM 4.14 系列的 msm 钩子即使预演或文件冲突失败也可能改写 /etc/device-sec-policy。预演入口在离线副本中使用 QEMU 与 bwrap。输入 root 必须是能复制的离线产品根，具备复制原属主、权限和扩展属性的权限。真实设备安装由独立的 v1.2 带屏训练命令执行，设备授权、锁和恢复基线均由站点明确提供。

```sh
record() {
  PYTHONPATH="$PWD/workflow/generic" python3.11 -B - "$@" <<'PYTHON'
from pathlib import Path
import sys
from provenance import need, read
kind, filename = sys.argv[1:]
data = read(Path(filename))
if kind == "bootstrap":
    need(data["status"] == "PASS", "bootstrap did not pass")
value = {"profile": ("package",), "bootstrap": ("result", "path"),
         "installed": ("site", "installed_root")}[kind]
for key in value:
    data = data[key]
need(isinstance(data, str) and data, "missing receipt field")
print(data)
PYTHON
}
pkg=$(record profile "$profile")
key=$(sha256sum "$profile" | cut -d ' ' -f1)
receipt=$(record bootstrap "$ORDERFILE_SCRATCH/$pkg/$key/shared/bootstrap/state.json")
installed=$(record installed "$receipt")
python3.11 -B workflow/v1/rpm_policy.py --root "$installed" \
  --rpm "$CANDIDATE_RPM" --qemu "$ORDERFILE_QEMU" --out "$NEW_PRIVATE_REHEARSAL"
```

除 /etc/device-sec-policy 外，用重复的 --hook 参数列全本产品由安装钩子管理的文件。真实安装必须先备份全部这些文件并登记摘要、权限和属主，回退时恢复并逐一复算；同 NEVR 替换前逐文件查询并记录实际归属，只有获准且归属验证通过时才可使用 --replacefiles。扩展 RPM 要核对原始 postinstall 的完整重命名范围与目标，含 .extension-kdbus 的库和 SONAME 链接必须依原脚本处理。脚本或归属有差异时停止。

## 6. 可带出的结果

只把 summary 的 JSON 交人工审核。固定字段包含 route、stage、status、counts，已验证报告可带固定夹具名、整数索引及页数。示例为 `{"route":"entry","stage":"collect","status":"PASS","counts":{"TRAIN":2,"HELD_OUT":2}}`。实际输出是数组。私有报告、状态文件、主机名、路径、源码、原始日志和二进制留在内网。

## 7. 首个 VD 包试点

1. 选择一个 DSO 或少量 DSO 的包。优先选有可重复退出的命令行入口、固定输入和可校验输出、可明确识别安装变体的包。TRAIN 和 HELD_OUT 各有独立输入或命令。
2. selftest 带回状态、用例数、profile 数和工具数。bootstrap 带回状态与实际构建次数。run_ordinary_builds、run_observation_builds 跨同一 scratch 中该描述的各次尝试累计，ordinary_builds、observation_builds 只统计当前配置。私下保留普通/观测构建命令、工具三方版本、冻结仓清单和等价性明细。
3. preflight 逐路线确认准入。baseline 和 train 带回目标、RPM 数；collect 分别带回 TRAIN 和 HELD_OUT 的进程数；generate 带回有序目标数；release、validate 带回状态；report 带回分场景的页数和已知身份数。带出的每个数均以实际 summary 输出为准，未执行阶段保留 MISSING。
4. 遇到 NO-GO 停止对应路线，不更换产品链接器。保留私有运行目录，人工审核后只带出固定字段的 summary。新试点不要照搬公开示例的架构和工具版本。

| 摸底结果 | G Entry | N Temporal |
|---|---|---|
| 原产品链接器为 GNU ld、gold 或其他非 LLD | LINKER_NOT_LLD | LINKER_NOT_LLD |
| LLD、原编译器通过 bare-entry 实际编译探针 | 可继续其他门禁 | 需要 Clang、匹配的 profdata 和 compiler-rt |
| 编译器非 Clang，或其版本和 profdata/运行库不符 | 按实际 driver 和入口探针裁定 | NO-GO |
| LTO、ThinLTO、ICF 或不能展开的参数 | NO-GO | NO-GO |
| armv7l、已绑定 pre-strip ELF 属性齐全，部署时已剥除该节 | 可继续 Thumb、EHABI、Thunk 验证 | 同左 |
| aarch64 | 可报告通用证据，专用门禁 NOT_VALIDATED | 还需匹配原生 Temporal 工具，专项未验收 |
| 未知架构、工具身份不符、变体无法唯一绑定、观测改变任何目标负载 | NO-GO | NO-GO |

GStreamer 配置在 Baseline、两路 Training 和 Release 两套 workload 中统一设置 GST_REGISTRY_FORK=no，使冷 registry 在主进程中扫描。每个场景、重复和构建臂从新的私有运行目录启动，GST_REGISTRY 指向该次运行的 gst-registry.bin。必须核对实际 loader、进程数及 stdout 摘要，其他包仍执行原有 fork 前缀刷写门禁。

## 8. 带显示器的真机训练

站点提供明确的 SDB 主机与端口、设备序列号与镜像 ID、两把专用锁、原始挂载选项、SDK UID、目标架构、已装 RPM 对照、目标 ELF 摘要、root 窗口授权、stock 包和完整恢复档。提供唯一连接且启用的显示端口及目标分辨率。还需工作负载的启动、退出、首帧信号、输入文件和摘要，以及所有应被保留的运行缓存范围。媒体与 fixture 在站点私有目录传递。

先在站点配置登记 `device_stock` 的已验证 app 与 ELF 证据，并为 `device_capture_receipts.entry`、`device_capture_receipts.temporal` 声明各自预定的私有 receipt 路径。随后完成第 4 章的 bootstrap、preflight、baseline 和 train。用具体启用的 G Entry 或 N Temporal 构建产物制作此前已验证的设备计划。G 路线若需要 recorder helper，使用 `workflow/v12/helper_rpm.py` 的 `build_helper` 从通过门禁的 worker ELF 生成私有 RPM。候选 ELF 的 Build ID、实际安装路径和 SHA 要与原始 profile 元数据绑定。计划包含有摘要的 stock、插桩 RPM、必要的许可路径收据、目标库和 app scene。

私有 Python 适配器提供 `adapter(settings)`，训练时返回 `physical.HeadedCollection`。向实例传入已验证的 stock 快照读取器、显示分辨率和需要的直接检查证据。站点配置另列两个 `device_locks`。以下命令从授权设备取样，收据保存在私有输出目录。

```sh
python3.11 -B orderfile-workflow v12 train --site "$PRIVATE_DEVICE_SITE" \
  --adapter "$PRIVATE_ADAPTER" --plan "$VERIFIED_COLLECTION_PLAN" --output "$PRIVATE_CAPTURE"
```

真机事务先备份 stock，再装插桩包、验证开机、运行 workload、读取稳定的 profile，最后从 stock 备份恢复并逐项核对。仅完整验证的采集收据可被 collect 使用。用私有站点配置中的采集收据路径绑定该轮，再执行第 4 章的 collect、generate、release、validate、report。没有合格训练身份的目标回退到 A。同一 RPM 的兄弟目标即使回退也要验证实际负载 SHA。通过 Release、原生落位、同轮 DSO 接口、HELD_OUT 和恢复门禁后，再签发名单与 SHA256。

参考适配器位于 [Tizen SDB 训练样例](examples/v12/tizen_site_adapter.py)。其私有配置读取 endpoint、serial、image、display_mode、stock、privilege_checker 和 license_paths。stock 提供常驻应用、目标库的 SHA 与标签、包 NEVRA 和 RPM 复验。license_paths 提供登记的缺失路径、按事务批准的清理范围及 RPM 验证依据。入口还要求两把显式设备锁。其他设备实现同样的备份、安装、重启就绪、训练、稳定拉取、恢复与只读复验事务。

签发前用实际候选 Release RPM 完成同设备的部署复验、独立 HELD_OUT 和 stock 恢复。私有站点的 `device_release_receipts.entry` 或 `device_release_receipts.temporal` 保存相应 JSON 的 path 与 sha256。证据 schema 为 `orderfile-device-release-v12`，包含：

- `stock_before`、`candidate`、`stock_after` 的摘要收据，三个开机各有独立 boot ID。快照包含 serial、image、UID、挂载、常驻应用 PID、NEVRA、RPM 复验、ELF SHA/SMACK、hooks、failed 集合和直接检查证据。
- `display`、`remount` 和 `held_out` 的摘要收据均指向候选开机。HELD_OUT 按包描述的 argv 和次数执行，记录 scene、workload_sha256、stdout_sha256 和有序 launches。每个 launch 记录 app_id、pid、boot_id、exit_observed 和有摘要的实际首帧日志。训练开机的 HELD_OUT 或性能测量中的单应用启动不能代替候选开机的完整 workload。
- `targets` 列候选的实际安装路径、SHA256、Build ID；`rpm_sha256` 列候选 RPM 的摘要。validate 联同 Release 与原生放置重新核对。缺少任一证据即停止，report 不会给出 PASS。

设备报告和签发计划明确声明 `route`，并锁定 `profile`、`site`、`baseline`、`training`、`collected`、`generated`、`release`、`validation`、`report` 各自的 path 和 sha256。validate 与 report 复验同一组构建、训练及采集摘要。TRAIN 或 HELD_OUT 任一目标缺页观测时，report 保留排查记录并停止签发。签发器再次核对完整观测以及同轮输入，创建含名单、SHA256SUMS、SIGNING.json 的新目录。

留存构建的 Build ID 复验需要独立的站点批准清单。站点审批方提供 JSON，`schema` 为 `orderfile-retained-site-approvals-v1`，`packages` 以包名为键，每项登记已批准的 `bootstrap_sha256` 和 `site_sha256`。审批方带外提供清单文件的 SHA256。CLI 先核对清单，再按包核对计划引用和实际读取的 Bootstrap、站点文件字节。

```sh
python3.11 -B orderfile-workflow v12 verify-build-id --plan "$RETAINED_PLAN" --output "$PROOF_DIR" \
  --site-approvals "$APPROVED_SITE_RECORD" --site-approvals-sha256 "$APPROVED_SITE_RECORD_SHA256"
```

每个包固定 profile、Bootstrap、普通构建证据、stock ELF、A、插桩和 Release 收据。Build ID (b) 只允许已完成 a–d 的同包兄弟 DSO 变化，从 A 捕获的闭包去掉注入选项重链，普通产物字节必须完全一致。LLD 复现归档若改写 RUNPATH 的前导斜杠，由已捕获的原链接参数还原。按依赖顺序验证，保存两侧摘要和证明引用。ARM driver 与编译器探针使用站点批准的 ORDERFILE_QEMU。普通时钟包装器、编译器和链接器仍分别绑定收据。

候选 Release 可先用 `v12 validate-release-native --plan "$RELEASE_INPUTS" --output "$NATIVE_PROOFS" --scratch "$GENERATION_SCRATCH"` 运行原生门禁。私有部署计划可把具有同一 HELD_OUT workload 的若干包纳入一次设备事务。提供各包的原生 PASS 收据、Generation、Release、训练与采集收据、Release 与 stock RPM、安装别名、已验收的活动显示与 boot ID，以及 stock 和预热 hooks 证据。顶层路线与每包 Generation、Release 的 device_run 必须一致。顶层 capture_sha256 锁定所有包的本次采集，各场景同用一次读取的原始采集快照。部署前核对原生证明引用的确是同一个 Release。设备侧使用 `v12 deploy-device-release --site "$PRIVATE_DEVICE_SITE" --adapter "$PRIVATE_ADAPTER" --plan "$DEPLOY_PLAN" --output "$DEVICE_RECEIPTS"`。该命令持双锁完成部署、候选 HELD_OUT 与 stock 恢复。

恢复复核后，每个包使用 `v12 report-device-release --plan "$RELEASE_INPUTS" --receipt "$DEVICE_RELEASE_RECEIPT" --output "$FINAL_REPORTS" --scratch "$GENERATION_SCRATCH"`。它生成 validate、report 和签发计划。Release 验证、报告和签发均使用同一个生成 scratch，保持锁定的依赖路径。

```sh
python3.11 -B orderfile-workflow v12 sign-device --plan "$PRIVATE_SIGNING_PLAN" \
  --output "$NEW_SIGNED_DIR" --scratch "$GENERATION_SCRATCH"
python3.11 -B orderfile-workflow v12 sign-device --plan "$PRIVATE_SIGNING_PLAN" \
  --output "$EXISTING_SIGNED_CATALOGUE" --namespace DALi/G
```

第二种用法持有目录级独占锁，核对输入收据、命名空间、既有名单和来源表，在同一文件系统封存完整的新版本，再一次交换整个目录。切换前失败时可以原命令重试。已存在的命名空间只有在 SIGNING.json、Release、validate 和 report 引用均匹配时才算本次发布已完成。DALi 真机试点已在同一候选 Release 开机上完成双应用 HELD_OUT，并在 stock 恢复后完成签发。新目录中的八份名单和校验清单与既有目录逐字节一致。[签发证据](evidence/workflow-v12/dv1-triple-prime-signing.tsv)

由普通 A 的链接对象清单运行 `orderfile-workflow v12 naming-plan --plan "$OBJECT_MANIFEST" --output "$FLAG_PLAN"`。按输出的 flags_by_target 启用 Clang 的 `-funique-internal-linkage-names`。Meson 用目标 c_args，CMake 用 target_compile_options；同一对象被未选 DSO 使用时拒绝。先留存不带旗标的 A 对照，再记录带旗标的编译和 ELF。用 `orderfile-workflow v12 prove-naming --plan "$OBJECT_MANIFEST" --output "$PROOF"` 生成 `UNIQUE_INTERNAL_LINKAGE_NAMES` 证据。清单列选中 targets、before/after_compile、before/after_links、before/after_elf，选中目标还需 before_native、after_native 各自真实的 ELF、原生 Map 和链接重放 tar。验证器从闭包、Map 和 ET_REL 相互印证活跃对象及编译收据，机器代码、已分配数据、重定位、外部符号或未选库有变化即停。在私有站点的 unique_linkage_proofs 按 SONAME 登记证明文件及 SHA256。generate 写入目标 manifest，Release 和 validate 复核同一证据。需要原生 Map 投影的目标使用站点工具表批准的 ORDERFILE_QEMU，收据保留其版本和摘要。同包 DSO 的 Build ID 证明从同一份锁定的 A 链接闭包先保留注入重链，与 A 字节比对，再去掉注入重链，与独立普通产物字节比对。两份证据均通过才允许引用。带有命名偏离的库仍需要与该命名配置一致的独立普通产物。

若 stock 缺 Build ID，带命名选项的普通包可以申请 `NAMING_DEBUGLINK_ONLY`。在私有站点 `naming_debuglink_proofs` 按 SONAME 登记摘要引用。证据必须同时满足以下四点，否则准入停止。

1. 不带选项的普通构建，其打包 ELF 与 stock 逐字节相同。
2. `verify_binding` 通过。证据中 `unnamed`、`named` 两侧都提供普通 ELF、打包 ELF、A 的 ELF、原生 Map、链接闭包和两次重链收据。命名证明绑定这两侧的产物，带选项的一侧还必须匹配实际准入的 A。
3. 带选项的普通打包 ELF 与 stock 的节数、节名、节大小和节地址均相同，`.gnu_debuglink` 文件名相同。逐字节比较只允许四字节 CRC 字段不同。
4. 该 CRC32 必须等于带选项构建自己的调试文件。保留该文件、调试 RPM、成员路径和同次构建的 RPM 清单，以便复核调试文件与 RPM 成员的 SHA256。调试文件缺失时停止。

A 的 (a) 收据标明 `NAMING_DEBUGLINK_ONLY` 和对应摘要，插桩与 Release 检查同一份 A 的绑定。留存 Meson 构建若先于此准入格式，`verify-build-id` 只在整组 stock 缺 Build ID 已明确批准、普通链接闭包可核对、所有 A/插桩/Release 目标的 (a)–(d) 全部通过后，另写 `admitted-builds.json`。若注入范围或目标链接证据不一致，停止复验。


离线复验 DALi G 的交接链使用交付树中的脱敏收据。将签发的 DALi G 目录作为参数，运行：

```sh
python3.11 -B tools/verify_device_receipts.py \
    evidence/workflow-v12/dv1-receipts "$DALI_G_SIGNED" --historical-export
```

校验器检查阶段间的导出摘要链、留存原始收据摘要之间的引用、开机与恢复身份，以及 8 份已签发名单和 SHA256SUMS 的字节。索引中的输入摘要表示前一阶段的脱敏导出。缺失的同轮绑定会报告字段并阻断复验。新链要在站点私有目录用 export_device_receipts.py 保留按摘要命名的原件、渲染日志、就绪、显示、挂载、预热归档和候选 RPM/ELF，再用严格模式复验。严格模式直接执行在线候选校验器，仅从该副本读取证据。早期严格导出缺少这些原件时，从完整事务目录重新导出，不能补写收据。复验要求每份导出 JSON 对应原件摘要，并按候选在线规则检查 HELD_OUT 场景、应用顺序、退出及首帧。历史链可加 `--historical-export` 核对留存摘要、原记录的引用和已签发名单的字节。完整的原始证据由站点私有留存。

DV-1‴、R22 和 GStreamer M4′ 使用 v1.2 严格规则之前的收据格式。它们只作为历史证据，不能作为新规则的样例。具体缺项见 [历史收据索引](evidence/workflow-v12/HISTORICAL_RECEIPTS.tsv)。留存的规范化 profile 仍可用来重放已有名单。

新一轮训练完成并恢复 stock 后，可用 `v12 prepare-device-handoff` 从已核对的 Baseline、Entry 和 Release 开始。为每个包提供 `profile`、`site`、`baseline`、`training`、`release` 的摘要引用。用 `--receipt` 指向本次恢复后的训练收据。程序运行标准 collect、generate 和原生 Release 门禁。只有名单字节、模式、命名证明与原构建一致，才可沿用原 Release 的 RPM。若有变化，先用本次 Generation 构建并验证新 Release，再部署候选。旧构建和旧收据保留原字节。

如果 stock 开机状态为 `BOOT_RACE`，交接计划各包引用的站点文件必须包含已批准的 `privilege_checker` 三项：`commands`、`commands_sha256` 和 `database_sha256`。

```sh
python3.11 -B orderfile-workflow v12 prepare-device-handoff \
    --plan "$PINNED_PILOT_INPUTS" --receipt "$FRESH_TRAIN_RECEIPT" \
    --scratch "$GENERATION_SCRATCH" --output "$FRESH_HANDOFF"
```

候选恢复、报告和临时签发完成后，`tools/export_device_receipts.py` 可在站点私有目录生成完整的训练到签发链。提供 Entry 验证目录和计划、候选事务目录和计划、handoff 目录、含每个包报告与签发收据的目录、合并的签发目录及新输出目录。用 `tools/verify_device_receipts.py` 在严格模式复验。原始收据不改，导出文件保存在私有 scratch。

## 9. 两种设备测量

| 模式 | 适用条件 | 内网额外输入 |
| --- | --- | --- |
| 开机内服务重启 | 同一开机内可以让待测播放器回到可核验的真冷状态。GStreamer M4′ 以服务主 PID 和出生时钟变化为证据。 | 服务名、进程名、已授权重启的健康单元、固定媒体和解码链证据、起播标记、同一显示条件。失败单元禁止手工拉起。 |
| 以开机为单位的 ABBA | 开机之间的共享页或常驻进程状态会变化。DALi 按 A G G A A G G A A G 运行，每组 5 个开机。 | A/G 包清单及摘要、app 与 dlog 首帧信号、显式显示分辨率、缓存工作负载、全系统可读取的 smaps 和目标 DSO 路径。 |

测量适配器实现下列接口。所有文件收据均为含 path、sha256 的对象。适配器把显示、CMA、remount、BOOT_RACE 和完整负载核对接到这些钩子。

| 接口 | 返回和证据 |
| --- | --- |
| admit(output) 和 restore(output) | 分别返回 stock 准入与最终恢复的快照收据。含挂载、UID、ELF SHA/SMACK、NEVRA、RPM 复验、hooks、failed 集合、检查器证据和常驻应用 PID 计数。主入口比对两份快照，少收据时停止。 |
| prepare(output) | 包含 stock_archive、warm_archive、warm_hooks、cache_hook、suffix 和 manifest。预热启动不计入统计。即使没有新增条目也要给出两份经过校验的归档和空清单。主入口展开归档，核对内容、SHA、属主、权限和 SMACK。 |
| arm_plan(arm)、install(arm, folder) 和 boot(arm, folder, retry) | 开机内模式的 arm_plan 返回批准的 RPM 摘要、ELF SHA/SMACK 和 cold_service 收据。install 返回带 arm、plan、serial、image、before_boot_id、rpm_sha256 和 elf 的实测安装收据。boot 返回相同的 arm、设备身份、实测载荷、installation 摘要引用、UID 与新 boot ID。ABBA 每次启动通过门禁后返回 boot ID，inspect_boot(arm, folder, error, retry) 负责失败诊断和归属验证。 |
| idle(folder, boot_id) 和 verify(boot_id, folder) | ABBA 的 idle 返回空闲全系统代码 PSS。两种模式的 verify 都返回同一开机、且与预热基线一致的 hooks 快照收据。 |
| display(boot_id, folder) | ABBA 每次开机、采样之前返回带 boot_id 的活动显示收据。记录唯一连接且启用的端口、分辨率、活动状态、timing 和证据来源。读不到活动模式或 timing 时登记 UNVERIFIED，并停止统计。 |
| sample(boot_id, cache, slot, folder, retry) | 回传 boot_id、PSS 和固定 timing 对象。timing 有 pid、observed_pids、start_ns、first_frame_ns、sample_ns，三个时刻同设备时钟。主入口复算首帧与采样延迟，核对 PID、非负指标和 4900–5500 ms 窗口。开机内模式拒绝跨组复用 boot ID，也拒绝复用相同的 boot、PID 和启动时刻。两种模式均实现 exit_missed(boot_id, error)，开机内模式另暴露 sdb、unit 和 comm。 |

开机内主入口在设备准入之前调用各组的 `arm_plan(arm)`，据此核定批准的 RPM 范围。该方法只能读取主机侧已批准的 RPM、预期 ELF 摘要、SMACK 标签和服务名，并将收据写到提前确定的主机目录。它不得读取设备状态或依赖 `admit(output)` 创建的目录。安装收据必须引用本次调用返回的同一份计划。

```sh
python3.11 -B orderfile-workflow v12 in-boot --site "$PRIVATE_DEVICE_SITE" \
  --adapter "$PRIVATE_ADAPTER" --output "$PLAYBACK_RESULTS"
python3.11 -B orderfile-workflow v12 abba --site "$PRIVATE_DEVICE_SITE" \
  --adapter "$PRIVATE_ADAPTER" --output "$APPLICATION_RESULTS"
```

ABBA 首次或切组才重装。同组相邻只重启。开机等待稳定后留存空闲快照，再做冷、热各 3 次。目标应用 PID 的首帧和首帧后 5 秒快照在设备一次完成，执行前校验已推送脚本的摘要。主机仍检查 4900–5500 ms 窗口。首帧超时和窗口外共用 MISSED 预算，每组 2 次、全程 4 次，同一序号只补测一次。ABBA 以开机为样本单位，同一开机的重复启动先取中位数。A 的前 2 次对后 3 次作漂移，观测不足禁止组间检验。

只验证收据链时限定两个组，例如 `--arm A --arm G --smoke`。每组开机一次，做 1 次冷试次与 2 次热试次。冷试次必须通过适配器的 `service_window(folder, boot_id)` 进入受控窗口，重启已获批的健康服务，复核新 PID、出生时钟和窗口关闭后的 UID。两组完成后重启恢复 stock，因此预计 3 次受控重启。冒烟不生成性能统计。

可预览两条设备流程，预览不会连接设备：

```sh
sh examples/v12/dv2-pilot.sh dali --print-only
sh examples/v12/dv2-pilot.sh gstreamer --print-only
```

开机内适配器提供 stock 和各臂的私有 RPM 文件映射。安装每臂及恢复 stock 前，测量入口核对 stock RPM、待安装 RPM 和当前系统的逐文件归属。在线门禁和严格离线复核也核对清单中的包集合与各臂批准计划一致，并列出缺少或多出的包。失败即停止该次替换或拒绝复验。

开机内模式的所有冷试次都要提供 cold_service 对应的重启收据，包含同一 boot ID 和重启前后的 PID 与出生时钟。热试次不重启服务。开机内模式成功后，用 `python3.11 -B orderfile-workflow v12 verify-in-boot --output "$PLAYBACK_RESULTS"` 复验 `in-boot-evidence.json`、每组安装与启动绑定、逐次收据、每臂 hooks、预热归档、MISSED 限额和 stock 恢复。旧测量缺失的绑定须按缺失字段记录。

服务进程可能以服务账户运行，普通账户无法读取其 `/proc` 条目，因此读取服务 PID 必须在 root 窗口内进行。

精确双侧 Mann–Whitney 以 `|U − n₁n₂/2|` 为极端程度，平局用平均秩并计入等于观测距离的排列。p 值为距离至少与观测值一样大的所有标签分配所占比例。例 `[1]` 对 `[2,2]` 得 `1/3`。GStreamer 的已发布开机内记录保留原报告的试次口径；跨开机推断使用 ABBA 的开机单位。

## 10. VD 预检、恢复和离线重放

- 在 VD 提前检查 SDB 输出是否带 CRLF、systemd 是否起分页器、dlog PID 是否补空格。交付 transport 在 shell 层统一 LF，systemctl 和 journalctl 明确使用 --no-pager。试点还应核实设备时钟、DLOG 缓冲、DMA/CMA、显示工作模式、服务名及可读的 /proc 字段。
- BOOT_RACE 只接受特权检查器单一失败。私有站点按样例声明 privilege_checker.commands、commands_sha256，并锁定六份数据库摘要。四项固定检查以 security_fw 身份及 System::Privileged 标签执行，分别检查 policy、privacy 和对应的两份 bkup。命令、对象、退出状态和数据库摘要都须符合。其他失败单元采集 status、journal、unit 文件与 ExecStart 的 RPM 归属。仅当这些项都不属本组安装包，且 ELF/SMACK/NEVRA、ro、UID、显示和 remount 都通过，才在同一槽受控重试一次。ABBA 全程最多 3 次。重试后仍失败或超过预算则恢复 stock 并停止。
- 初始设备身份、挂载或 stock 不匹配时停止准入。应用失败、未经归因的 remount、cache 清单外增加或条目变化、超出 MISSED 预算时恢复 stock，随后停。root-off、设备身份、部分安装或恢复自身的错误要保留现场和恢复收据，不能继续试次。设备禁止执行 rpm --test、--nodeps 或未经授权的设置变更。
- “保留现场”不等于已恢复。私有站点为同一块板和同一对原锁固定 `device_recovery_state`，放在长期保留、设备执行账号可写的目录。未完成的 ACTIVE 或 HELD 会阻止再次启动试点。保留该状态文件、原始运行目录和其中的 stock 快照、安装收据、备份、必要的原计划及 RPM。授权后使用下列入口。恢复器按原锁、序列号、受控重启、已安装包清点、stock 恢复、完整复核的顺序执行，并持久保存各项收据。失败仍保留 HELD，用新输出目录重试。

```sh
python3.11 -B orderfile-workflow v12 recover --site "$PRIVATE_DEVICE_SITE" \
  --adapter "$PRIVATE_ADAPTER" --output "$NEW_RECOVERY_RECEIPTS"
```

适配器提供 `recovery_identity()`、`recovery_reboot(initial,folder)`、`recovery_inventory(boot)` 和 `recovery_restore(plan,backup,run,before,boot,folder)`。前两项返回序列号、镜像与 boot ID，第三项返回同一开机的包名到完整 NEVRA 映射，最后一项返回新开机上的 stock 复核摘要。原批准计划、准入、派生计划、hook 归档与文件清单须保留和复验。旧开机、库存不符或任一恢复收据不完整时，状态保持 HELD。Tizen 训练样例使用原窗口备份及原计划内的 stock RPM，重装前匹配各 RPM 与 hooks 的摘要。

v1.2 已知限制：开机内测量如果在设备准入之前出错（例如适配器的 `arm_plan` 出错），流程仍会把状态记为 HELD，但这份记录没有准入和回滚输入，`v12 recover` 会以 `recovery has no sealed admission and rollback inputs` 停止。遇到这种情况，请保留状态文件和运行目录，不要修改记录，然后联系交付方。该问题计划在 v1.3 修复。离线 G/N 流程不受影响。

- Build ID 只能通过 scope、A 等价与 G/N 检查后注入。编译时钟必须由可审核证据固定。CMake 只许可证明过的安装改写／重链接。DSO 接口、源码、ET_REL、闭包或候选部署不匹配均阻断。训练数据不足、UNKNOWN 或严格排除超过 2% 维持原回退。
- 换根重放命令为 `python3.11 -B tools/replay_signed.py "$COPY_OF_SIGNED" "$NEW_REPLAY_OUTPUT" --artifact-root "$READ_ONLY_ARTIFACT_MIRROR"`。输出位于镜像外。原绝对路径去掉前导斜杠后映射至镜像，绝对软链接须转换为镜像内的引用或目标字节。重放仅访问新根。

```text
COPY_OF_SIGNED/
  SHA256SUMS
  SOURCES.tsv
  <路线及包目录>/<名单>.order
READ_ONLY_ARTIFACT_MIRROR/
  <原绝对路径去掉前导斜杠>/<生成目录>/
    target.json 或 TARGET.json
    generation/generation.json
    generation/dependency-lock.json
    generation/release.order
  <原绝对路径去掉前导斜杠>/<各引用产物>/
    ELF、Map、闭包 tar、编译收据、源文件和 depfile
    TRAIN 载荷和收据、Release 验证引用、已锁定的工具
```

  manifest 和收据中的相对引用保留原目录关系。以实际摘要锁中的引用为完整清单。


### 紧凑副本交接

紧凑副本提供 `REPLAY-INPUTS.tsv`，含相对工件路径、字节数和 SHA256。补充镜像提供 `SUPPLEMENT-SHA256SUMS`，为每个补充文件列 SHA256、相对路径。总索引 `ALL-REPLAY-INPUTS.tsv` 列工件相对路径、字节数及用途。交接消息分别提供两个副本清单与总索引的 SHA256，并复用签发目录的 SHA256SUMS 摘要。校验三份索引以后再组装。

本次紧凑交接的清单摘要如下。重新复制工件后由交接方另行提供该批摘要。

| 清单 | SHA256 |
| --- | --- |
| `ALL-REPLAY-INPUTS.tsv` | `9f3cf232eed189d6aa4112cf80ed39bfd61bdce2f944a83fa10294e914c39cee` |
| `REPLAY-INPUTS.tsv` | `486918c0ed8cd3cce4e7f7066d86bf443fa56e4863e3aa40a2bab00c7222f5a1` |
| `SUPPLEMENT-SHA256SUMS` | `e69e332d44d1d9814b287a320203e4e93827794effefe99acdb2e4e6447fa8f0` |

组装时逐条读取总索引。紧凑副本清单命中的记录使用紧凑副本，即使补充镜像也有同名文件。其余记录必须在补充清单中。要求相对路径规范，且副本文件的大小和 SHA256 均与索引一致。在一个新根中按相对路径复制这些字节，重复、缺失、越界或摘要不符时停止。紧凑副本负责 GLib 的整个保留子树，其中缺失的条目不能从旧镜像补齐。

签发目录和工具 wheel 根据紧凑副本清单单独校验。组装根只读挂载，遮蔽原工件根，并在组装根之外指定输出，执行上节的显式工件根重放命令。逐份比对新输出与签发目录中的名单，并检查汇总数量。
