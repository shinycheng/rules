# rules

Surge 分流规则。按策略组合并上游规则集，GitHub Actions 每 6 小时自动同步上游更新。

## 目录

| 路径 | 说明 |
|---|---|
| `sources.yaml` | 规则源清单。条目顺序就是 Surge `[Rule]` 的匹配顺序 |
| `local/` | 自己维护的规则文件 |
| `dist/surge/*.list` | 生成的规则集（自动生成，不要手改） |
| `dist/surge-rules.conf` | 生成好的 Surge `[Rule]` 段，可直接粘进配置 |
| `scripts/build.py` | 抓取、合并、去重，写入 `dist/` |
| `scripts/verify.py` | 核对合并后的分流结果与逐个引用原规则集完全一致 |

## 常见操作

- **加自己的规则**：写进 `local/` 下的文件（新文件要加到 `sources.yaml` 对应条目的 `sources` 里）。
- **剔除上游某条规则**：在 `sources.yaml` 对应条目下加
  ```yaml
  exclude:
    - DOMAIN-SUFFIX,facebook.com
  ```
- **换上游**：改 `upstreams` 里的地址，或条目里的 `sources`。

推送这些文件后 Actions 会自动重新构建；也可以在 Actions 页面手动运行 “Sync rules”。

## 安全措施

- 上游文件抓取失败，或规则数比上次少 30% 以上：保留旧文件，并开 issue（标签 `sync-warning`）提醒。
- `verify.py` 不通过（合并后的分流与原始分流不一致）：本次不提交，并开 issue。

## 本地运行

```bash
pip install pyyaml
python scripts/build.py && python scripts/verify.py
```
