# 许可证提示

交付代码保留其原有许可证和第三方声明。

| 文件 | 来源与边界 |
| --- | --- |
| `workflow/vendor/chromium/cluster.py`、`LICENSE` | Chromium 的函数调用图聚类代码与随附 BSD 声明。仓库内最早可核对的文件名为 `workflow/vendor/chromium/cluster.py`，见导入记录 `4d6d664`，交付树迁入记录为 `7c4fd59`。上游仓库内的原始路径、版本或提交号未能确认。交付文件及许可证与 `workflow/generic/google_adapter.py` 的固定摘要一致。项目适配仅在加载的副本中，为最终按二进制大小或符号数排序的并列项加入词典序，保留原文件及聚类内部规则。 [BSD 声明](workflow/vendor/chromium/LICENSE) |
| `workflow/vendor/dwarf/dwarf_identity.py` | 项目在仓库内维护的 DWARF 身份验证代码，见 `4d6d664`、`4958c2f`；它使用由站点单独提供的 pyelftools。 |
| `workflow/vendor/validator/elf.py`、`workflow/vendor/validator/layout.py` | 项目维护的 ELF 与 LLD Map 读取、布局验证代码，见 `4d6d664`、`4e854a8` 和交付树迁入记录。LLD Map 是输入格式。 |

## 合成媒体夹具

`workflow/v1/workloads/gstreamer/held-out.s16le` 首次在 `dd562b3` 登记。原始生成命令未能确认。交付树附有对该序列的逐字节重建器。夹具为 256 个单声道、带符号的小端 16 位 PCM 整数，无音频录制或外部采样。样本从 −1920 到 1920 以 128 递增，每 31 个重复。按下列方式重建后可与原文件核对。

```sh
python3.11 -B workflow/v1/workloads/gstreamer/generate-held-out.py "$NEW_PCM_FILE"
cmp "$NEW_PCM_FILE" workflow/v1/workloads/gstreamer/held-out.s16le
```

重建的 512 字节已通过字节比较，SHA256 为 `ff43e93761bb3b0ede8fc719acda4cc19866b58bd26fedcf461f628f11b2e857`。

DWARF 读取需要调用方离线提供原版 pyelftools 0.32 wheel。v1.2 不重分发该 wheel。其上游许可证及 Construct 的许可证随原版安装包提供。
