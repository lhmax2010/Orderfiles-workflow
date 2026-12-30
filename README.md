# Common Orderfile Workflow v1.2

为 G Entry 和 N Temporal 提供离线构建、训练、名单生成和 Release 校验。v1.2 增加可复用的带屏采集、开机内服务重启测量和以开机为统计单位的 ABBA 测量。

- 第一次使用请先读[使用手册](USER_MANUAL_CN.md)：流程介绍、上手步骤、输出位置和常见停止原因。
- 每个门禁的判据、站点字段和真机接口见 [ClineSR 执行指南](CLINESR_GUIDE_CN.md)。先校验发行树和站点提供的工具字节，再执行 bootstrap。
- [设备包和 workload 示例](examples/v12/) 涵盖 DALi、GStreamer。私有站点提供连接、输入、服务和显示证据。原始 pyelftools 0.32 wheel 由站点离线提供，通过 `ORDERFILE_PYELFTOOLS_WHEEL` 指定。
- 收到发行树后，先按交付消息核对提交号和 `SHA256SUMS` 摘要，再运行 `python3.11 -B tools/release_v12.py --check --expected-sha256 <摘要>` 和 selftest（指南第 1–2 节）。
- 已知限制见[变更说明](RELEASE_NOTES.md#已知限制)。
- [能力对照表](INTEGRATION_V12.tsv)、[变更说明](RELEASE_NOTES.md)、[RPi4 结果](COMMON_WORKFLOW_V12_REPORT.md) 和 [名单重放](OFFLINE_REPLAY_V12.tsv) 随发行版分发。
- 历史 [v1.1 验收报告](COMMON_WORKFLOW_V11_REPORT.md) 和 v1.1 留存证据作为基线存档。对外发布仍须经过项目授权审核。[许可说明](LICENSE_NOTICES.md)
