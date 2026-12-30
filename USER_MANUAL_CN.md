# 使用手册 · Common Orderfile Workflow v1.2

本手册介绍流程做什么、怎么跑、结果在哪里、出问题怎么办。每个门禁的完整判据、字段约定和真机接口见 [ClineSR 执行指南](CLINESR_GUIDE_CN.md)，本手册在相应位置注明章节。

## 1. 这个流程做什么

流程为一个软件包里的若干共享库各生成一份**函数顺序名单**（orderfile），并在发布构建时通过 LLD 的 `--symbol-ordering-file` 使用它。名单把启动和常用路径上的函数排在一起，进程实际载入内存的代码页因此减少。源码、编译选项和函数机器码都不变。

- **输入**：产品源码的 Git checkout、站点的 GBS 环境和 gbs.conf、一份站点配置（site.json），以及一份包描述（profile，写明目标库、训练场景和验证场景）。
- **输出**：每个目标库的名单（`release.order`）、用名单重链接的 Release RPM、逐库落位和回退原因、训练和验证两种场景下的代码页数对比。
- **原则**：任何一项检查不通过就停止，或者让该库回退到原版。不放宽门禁，不更换产品链接器。

## 2. 两条路线

| | G 路线（Entry） | N 路线（Temporal） |
|---|---|---|
| 采集方式 | 函数入口插桩，记录训练时实际执行过的函数 | Clang 时序插桩加 Balanced Partitioning，按首次执行时间排序 |
| 额外工具 | llvm-objdump | Clang、匹配的 llvm-profdata、compiler-rt profile 库 |
| 适用 | 原编译器能通过入口插桩探针即可，不要求 Clang | 原编译器必须是 Clang，且版本与 profdata 和运行库一致 |
| RPi4 实测 | DALi −37.3%，GStreamer −18.5% | GStreamer −12.1%，DALi 的 C++ 路线回退 |

默认 `--route both` 两条路线一起跑，共用普通构建和 Baseline。只有 G 的工具齐备时，用 `--route entry`。

## 3. 流程总览

```text
 校验交付树 → selftest
      │
 bootstrap ─ 普通构建、冻结依赖、观测构建，核对产物与原版逐字节一致
      │
 preflight ─ 准入：工具、架构、链接器、LTO/ICF、Build ID、变体
      │
 baseline ─ 两路共用的基线构建（A），留存链接闭包和 Map
      │
 ┌────┴────┐
 G 路线    N 路线      每条路线分别运行以下阶段：
 train      ─ 只对目标库插桩构建
 collect    ─ 运行 TRAIN 和 HELD_OUT 场景，采集 profile
 generate   ─ 只用 TRAIN 数据生成名单，逐库过门禁，不合格的库回退到 A
 release    ─ 从原源码重链接，只给通过的库加排序参数
 validate   ─ 核对落位、ABI、段、armv7l 的 Thumb/EHABI/Thunk、两套场景输出
 report     ─ 两个场景各自的已知函数数和代码页数
 └────┬────┘
 summary ─ 只含固定字段的 JSON 摘要，可交人工审核
```

| 阶段 | 做什么 | 主要产出 | 不通过时 |
|---|---|---|---|
| bootstrap | 用原 spec 做普通构建，按实际 RPM 冻结依赖，再用冻结仓做观测构建 | 冻结仓、安装根、等价性记录 | 产物与原版不一致即停 |
| preflight | 逐路线检查是否具备排序条件 | 每项检查的结论和原因 | 返回 NO-GO 和 reasons |
| baseline | 两路共用的原版构建 | RPM、链接闭包、原生 Map、场景输出 | BLOCKED |
| train | 插桩构建 | 插桩 RPM 和链接记录 | 任一目标没有编译证据即停 |
| collect | 运行训练和验证场景 | 按进程保存的原始 profile | 输出不符、出现重复或来源不明的进程即停 |
| generate | 生成名单并过门禁 | `release.order`、`identity.tsv`、`coverage.json` | 单个库回退到 A；全部失败才阻断 |
| release | 带名单的发布构建 | Release RPM、实际链接日志 | 辅助链接带上排序参数或未选库发生变化即停 |
| validate | 校验发布产物 | 逐库落位数和各项校验结果 | 不通过的库保持 A |
| report | 统计页数 | 每个场景的代码页数 | BLOCKED |

## 4. 准备

**主机**：Linux，Python 3.10 或 3.11，GBS，bwrap，guest 架构的 binfmt/QEMU，rpm、rpmbuild、cc、ar、objcopy、readelf。可用磁盘不少于 50 GiB，可用内存不少于 10 GiB，资源不足时流程会等待。

**站点提供的文件**：

| 文件 | 说明 |
|---|---|
| 产品源码 Git checkout | 干净的工作树，路径写入 site.json 的 `source` 或环境变量 `ORDERFILE_SOURCE` |
| gbs.conf 和 GBS profile | 使用产品原有的配置和仓 |
| site.json | 从 [站点配置样例](workflow/v1/site.example.json) 复制，填写架构、锁、工具版本和 SHA256（指南第 2 节） |
| 包描述 | 从 `workflow/v1/profiles/` 下的现成描述复制修改（见第 6 节） |
| pyelftools 0.32 wheel | 不随交付树分发，由站点离线提供 |

**环境变量**：

| 变量 | 含义 |
|---|---|
| `ORDERFILE_SITE` | site.json 的路径 |
| `ORDERFILE_SCRATCH` | 运行目录根，所有中间结果和状态都在这里 |
| `ORDERFILE_RPM_TMPDIR` | 主机 RPM 的临时目录，须可写 |
| `ORDERFILE_ASSETS` | workload 输入文件的根，默认是交付树 |
| `ORDERFILE_PYELFTOOLS_WHEEL` | pyelftools wheel 的路径 |
| `ORDERFILE_LLD`、`ORDERFILE_READELF` | 主机工具，两条路线都要 |
| `ORDERFILE_OBJDUMP` | G 路线 |
| `ORDERFILE_CLANG`、`ORDERFILE_PROFDATA` | N 路线 |
| `ORDERFILE_QEMU` | armv7l、aarch64 或 QEMU 采集时需要 |

每个工具都必须在 site.json 的 `tools` 里登记版本和 SHA256，流程会核对实际字节。

## 5. 快速开始

下面以交付树自带的 GStreamer 描述为例。换成自己的包时，只需替换描述文件。

**第 1 步：校验交付树。** 交付消息里有一行 `SHA256SUMS <摘要> commit <提交号>`。

```sh
cd common-orderfile-workflow-v1
git rev-parse HEAD            # 应等于交付消息中的提交号
python3.11 -B tools/release_v12.py --check --expected-sha256 <交付消息中的摘要>
```

**第 2 步：设置环境并运行自检。** 自检不需要产品源码，只用临时夹具。

```sh
export ORDERFILE_SITE=/srv/orderfile/private/site.json
export ORDERFILE_SCRATCH=/srv/orderfile/scratch
export ORDERFILE_RPM_TMPDIR=$ORDERFILE_SCRATCH/rpm-tmp
export ORDERFILE_ASSETS=$PWD
export ORDERFILE_PYELFTOOLS_WHEEL=/srv/orderfile/wheels/pyelftools-0.32-py3-none-any.whl
export ORDERFILE_LLD=/usr/bin/ld.lld ORDERFILE_READELF=/usr/bin/readelf
export ORDERFILE_OBJDUMP=/usr/bin/llvm-objdump ORDERFILE_CLANG=/usr/bin/clang
export ORDERFILE_PROFDATA=/usr/bin/llvm-profdata ORDERFILE_QEMU=/usr/bin/qemu-arm
mkdir -p "$ORDERFILE_RPM_TMPDIR"
python3.10 -B orderfile-workflow selftest --site "$ORDERFILE_SITE"
python3.11 -B orderfile-workflow selftest --site "$ORDERFILE_SITE"
```

两种 Python 下都必须全部通过，跳过 0 项。任何一项跳过都算 NO-GO。

**第 3 步：按顺序运行全部阶段。** 上一步通过才继续。

```sh
profile=workflow/v1/profiles/gstreamer.json
for stage in bootstrap preflight baseline train collect generate release validate report; do
  python3.11 -B orderfile-workflow "$stage" --profile "$profile" --route both || break
done
```

**第 4 步：查看摘要。**

```sh
python3.11 -B orderfile-workflow summary --profile "$profile" --route both
```

## 6. 写包描述

包描述是一个 JSON 文件，字段定义见 [JSON Schema](workflow/v1/package.schema.json)，逐字段说明见指南第 3 节。下面的示例删减了 GStreamer 描述的部分内容：

```json
{
  "schema": "common-orderfile-package-v1",
  "package": "gstreamer",
  "spec": "packaging/gstreamer.spec",
  "architecture": "armv7l",
  "build_system": "meson",
  "collection": "qemu-user",
  "targets": [
    {"soname": "libgstreamer-1.0.so.0",
     "installed_variant": "product",
     "install_path": "usr/lib/libgstreamer-1.0.so.0",
     "variants": [{"name": "product",
                   "output": "*/build/subprojects/gstreamer/gst/libgstreamer-1.0.so.0.*"}]}
  ],
  "workloads": {
    "TRAIN":    {"argv": ["/usr/bin/gst-launch-1.0", "-q", "audiotestsrc", "num-buffers=4", "..."],
                 "inputs": [], "oracle": "exit-and-stdout", "repetitions": 1,
                 "stdout_sha256": "<固定输出的摘要>"},
    "HELD_OUT": {"argv": ["/usr/bin/gst-launch-1.0", "-q", "filesrc", "location={assets}/...", "..."],
                 "inputs": [{"path": "...", "sha256": "..."}], "oracle": "exit-and-stdout",
                 "repetitions": 1, "stdout_sha256": "<固定输出的摘要>"}
  },
  "policy": {"exclude_and_record": false, "non_inline_limit_percent": 2}
}
```

`source_rpm_sha256`、`source_members` 等其余字段，以 [完整描述](workflow/v1/profiles/gstreamer.json) 为准。

写描述时注意以下几点：

- **targets**：每个目标库写 SONAME、所有构建变体，以及实际安装的是哪一个变体。动态加载的插件要写 `install_path`。
- **TRAIN 和 HELD_OUT 必须相互独立**：名单只用 TRAIN 生成，HELD_OUT 只用于验证。两者应使用不同的输入或命令。
- **输出要能核对**：场景命令能够自行退出，并产生固定输出。输出摘要写进 `stdout_sha256`。
- **选包**：第一个包宜选库少、有命令行入口、输入固定的包。

## 7. 运行目录和输出位置

每个包的运行目录是 `$ORDERFILE_SCRATCH/<包名>/<包描述的 SHA256>/`。修改包描述会得到一个新目录，旧结果不受影响。

```text
$ORDERFILE_SCRATCH/<包名>/<描述摘要>/
  shared/
    bootstrap/   preflight/   baseline/        两路共用
  entry/                                       G 路线
    train/  collect/  generate/  release/  validate/  report/
  temporal/                                    N 路线，结构相同
  COMPARISON.json                              两路都通过后，A、G、N 三种布局的页数对比
  PRODUCT_REPORT.json                          汇总：各路线 Release RPM、逐库落位或回退原因、页数
```

- 每个阶段目录里有 `state.json`，记录当前状态，以及本次尝试所在的 `attempt-*` 目录。尝试目录里的 `result.json` 是该阶段的详细结果。
- 名单在 generate 阶段尝试目录的 `generation/release.order`，同一目录里还有 `identity.tsv` 和 `coverage.json`。
- Release RPM 的位置记录在 release 阶段的 `result.json` 里，同时汇总在 `PRODUCT_REPORT.json` 中。
- 这些私有文件（源码、日志、二进制、路径）全部留在站点内。可以带出的只有 summary 输出（指南第 6 节）。

## 8. 读结果

summary 输出一个 JSON 数组，每个阶段一行。下面示例中的数值只作示意：

```json
[{"stage":"bootstrap","status":"PASS","counts":{"ordinary_builds":1,"observation_builds":1}},
 {"route":"entry","stage":"generate","status":"PASS","counts":{"ordered":3}},
 {"route":"entry","stage":"report","status":"PASS","counts":{},
  "pages":[{"fixture":"TRAIN","index":0,"observed":320,"known":320,"baseline_pages":61,"release_pages":13}]}]
```

| 状态 | 含义 | 下一步 |
|---|---|---|
| PASS | 该阶段通过 | 继续下一阶段 |
| NO-GO | 准入不满足，原因写在 reasons 里 | 按原因处理（见第 9 节），不能处理就停止该路线 |
| BLOCKED | 执行中停止 | 查看该阶段 `state.json` 的 reason 和尝试目录 |
| NOT_VALIDATED | 当前架构的专用检查还不完整（例如 aarch64） | 不产出产品 PASS |
| MISSING | 该阶段还没有运行 | 从这一阶段继续 |
| RUNNING | 正在运行，或者上次中断 | 确认没有进程在跑后，重新运行该阶段 |
| STALE | 上游阶段或包描述已经变化，本阶段的结果作废 | 从变化处开始重跑 |

`pages` 中，`baseline_pages` 和 `release_pages` 是同一场景下原版和排序后的 4 KiB 代码页数，`known` 和 `observed` 分别是已解析的函数数和观测到的函数数。这是静态页数，不能代替设备上的内存测量。

## 9. 常见停止原因

| 现象 | 原因 | 处理 |
|---|---|---|
| `LINKER_NOT_LLD` | 产品用 GNU ld、gold 等链接 | 该包不适用，不更换链接器 |
| preflight 报 LTO、ThinLTO 或 ICF | 这些选项会改变函数身份 | 两条路线都 NO-GO |
| N 路线 NO-GO，G 正常 | 编译器不是 Clang，或者 profdata、运行库与编译器版本不符 | 只跑 `--route entry` |
| 某个库在 generate 回退 | 存在 UNKNOWN 符号，或排除比例超过 2% | 该库保持原版，其余库继续 |
| 缺少 Build ID | 原版库没有 Build ID | 按指南第 4 节登记原版证据后注入，没有证据则 NO-GO |
| bootstrap 不等价 | 观测构建改变了产物 | 停止，保留现场，联系交付方 |
| 长时间无进展 | 等待磁盘、内存或 I/O 资源，或者等待锁 | 正常现象，等待记录在 `resource-wait.json` |
| 构建失败 | spec 或环境问题 | 根据日志写修复说明，用 `--repair-note <说明文件>` 重试同一阶段，最多一次（指南第 5 节） |

中断后，用相同的包描述、`ORDERFILE_SCRATCH` 和 site.json，从失败的阶段重新运行，已通过的阶段不需要重跑。

## 10. 真机部分（可选）

离线流程得到的是名单和静态页数。如果还需要在设备上训练、验证候选 Release 或测量内存，使用 `v12` 子命令。这些命令需要站点提供设备授权、两把设备锁、stock 恢复档和一个私有适配器。适配器的写法参考 [Tizen SDB 样例](examples/v12/tizen_site_adapter.py)。

| 目的 | 命令 | 指南章节 |
|---|---|---|
| 设备上训练采集 | `v12 train` | 第 8 节 |
| 候选 Release 部署、HELD_OUT 验证、恢复原版 | `v12 deploy-device-release`，然后 `v12 report-device-release` | 第 8 节 |
| 签发名单 | `v12 sign-device` | 第 8 节 |
| 服务类组件的内存测量（开机内重启服务） | `v12 in-boot`，然后 `v12 verify-in-boot` | 第 9 节 |
| 界面类组件的内存测量（以开机为单位的 ABBA） | `v12 abba` | 第 9 节 |
| 中断后恢复设备 | `v12 recover` | 第 10 节 |

预览两条设备流程的完整命令（不连接设备）：

```sh
sh examples/v12/dv2-pilot.sh gstreamer --print-only
sh examples/v12/dv2-pilot.sh dali --print-only
```

设备侧禁止运行 `rpm --test` 和 `--nodeps`。中断后不要手工修改恢复状态文件。已知限制见 [变更说明](RELEASE_NOTES.md#已知限制)。

## 11. 名单用到产品

流程内的 Release RPM 已经用名单链接，并通过了校验，可直接用于设备测量。正式接入产品时，由包维护方按常规变更流程把名单放进包源码，并在对应目标库的链接参数里加 `-Wl,--symbol-ordering-file=<库>.order`，这一步不在本流程内。源码或编译选项有较大变化后，应重跑流程更新名单。

## 12. 文档索引

| 文档 | 内容 |
|---|---|
| 本手册 | 流程介绍、上手步骤、输出位置、常见问题 |
| [ClineSR 执行指南](CLINESR_GUIDE_CN.md) | 每个门禁的判据、站点字段、真机接口和恢复规则 |
| [变更说明](RELEASE_NOTES.md) | v1.2 新增能力、门禁和已知限制 |
| [RPi4 结果](COMMON_WORKFLOW_V12_REPORT.md) | 样机上的测量数据 |
| [能力对照表](INTEGRATION_V12.tsv) | 每项能力对应的实现和验证 |
| [名单重放](OFFLINE_REPLAY_V12.tsv) | 已签发名单的逐字节重放结果 |
