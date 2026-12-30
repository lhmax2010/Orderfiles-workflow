# Common Orderfile Workflow v1.2 · RPi4 结果

数据取自 RPi4 上的 DALi 和 GStreamer 测量。设备均接 1080p 显示器，比较口径按各自 workload 区分。

| 场景 | A | G | N | 测量口径 |
| --- | ---: | ---: | ---: | --- |
| GStreamer USB 播放 | 1620 KiB | 1320 KiB（−18.5%） | 1424 KiB（−12.1%） | 真冷起播，开机内重启媒体服务，10 个库的代码页 PSS 合计 |
| DALi 界面框架 | 3273 KiB | 2051 KiB（−37.3%） | C++ 路线回退 | 启动后 8 个库的全系统代码页 PSS，每组 5 次开机的中位数，p≈0.008 |

GStreamer G 签发 10 个库，N 签发 8 个库，回退项仍留在测量库范围内。DALi 的五次 G 开机均低于五次 A，冷、热首帧耗时的组间差异证据不足。N 的 C++ 路线保留 A。上述样机数字用于验证流程，VD 产品须以该站点的镜像、场景和门禁重新测量。

唯一内部链接名的留存工件复核确认 43 个目标对象的代码、已分配数据和重定位一致，8 个未选库的链接及安装字节一致。[机器证明](evidence/workflow-v12/UNIQUE_INTERNAL_LINKAGE_NAMES.json)

[逐文件字节重放](OFFLINE_REPLAY_V12.tsv) · [能力与验证映射](INTEGRATION_V12.tsv)

## 发行验收

独立交付树在 Python 3.10 和 3.11 下各运行 228 项自检，均通过，跳过 0。离线重放 39 份名单，全部逐字节一致。

## 最终版本真机验证

DALi 在最终版本上验证至名单生成。候选 Release 部署、HELD_OUT、恢复和签发的覆盖范围，以及 GStreamer 开机内冒烟的停止位置，见[设备验证说明](evidence/workflow-v12/DEVICE_VALIDATION_FINAL.md)。
