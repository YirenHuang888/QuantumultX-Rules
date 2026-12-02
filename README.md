# Quantumult X 个人规则

全原生规则（`reject-dict` + `jsonjq-response-body`，**零本地 JS 脚本依赖**，需 Quantumult X 1.5.3+）。支持「极简远程订阅版（约 68 行，推荐）」与「全离线打包版」两种生成方式。

| 文件 | 用途 |
| --- | --- |
| [filter/filter.list](filter/filter.list) | 知乎 HTTPDNS 拦截（防绕过重写）、个人广告域名拦截与 `btrace.qq.com` 直连例外 |
| [rewrite/rewrite.conf](rewrite/rewrite.conf) | 知乎去广告全原生重写（7 条规则：禁 HTTPDNS、SDK 预加载、开屏、推荐流、悬浮框、回答间、回答底部） |
| [scripts/sources.json](scripts/sources.json) | 四份上游规则的固定提交与 SHA-256 校验值 |
| [scripts/build_config.py](scripts/build_config.py) | 生成极简远程订阅版（`--mode remote`）或全离线打包版（`--mode local`） |
| [config.example.conf](config.example.conf) | 无节点凭据的极简样例配置 |
| [capture/README.md](capture/README.md) | iPhone 无缝抓包、热加载试规则与本地 HTTPS 验收 |
| [scripts/zhihu.js](scripts/zhihu.js) | 历史归档脚本（已全部由原生 `jsonjq-response-body` 替代，不再需要复制到手机） |

---

## 一、生成清爽配置（推荐极简 68 行版）

私有底稿（含节点订阅与 MITM 证书）及生成结果始终放在公开仓库外（如 `../fack-ads-private/local-first/`）：

```powershell
# 1) 自用极简版（约 68 行，附带 PC-Lab 抓包调试开关，保留现有证书）
python scripts/build_config.py --mode remote --include-lab `
  --base ../fack-ads-private/local-first/base.private.conf `
  --output ../fack-ads-private/local-first/config.clean.conf

# 2) 从零部署 / 分享给第二台手机的极简版（约 62 行，去掉旧证书与调试节点）
python scripts/build_config.py --mode remote --fresh-certificate `
  --base ../fack-ads-private/local-first/base.private.conf `
  --output ../fack-ads-private/local-first/config.clean.share.conf

# 3) 如需完全离线打包版（将上游快照全部展开内嵌），可继续使用 --mode local
python scripts/build_config.py --mode local `
  --base ../fack-ads-private/local-first/base.private.conf `
  --cache ../fack-ads-private/upstream-20261202 `
  --output ../fack-ads-private/local-first/config.phone.conf
```

---

## 二、从零开始在手机上配齐（3 步，1 分钟完成）

> 已彻底移除对 `zhihu.js` 的依赖，**不需要往手机 `Scripts` 目录拷任何脚本文件**。

1. **导入配置**：在 Quantumult X 点右下角风车 →「配置文件」→ 先导出当前配置作备份 → 再点「导入配置」选择刚生成的 `config.clean.conf`（或 `config.clean.share.conf`）。
2. **拉取远程规则与节点**：
   - 点「更新全部节点资源 / 远程分流 / 远程重写」，QX 会自动拉取你的 GitHub `rewrite/rewrite.conf` 以及锁定提交的上游规则。
   - 如使用 `config.clean.share.conf`（新设备），在「MITM」中生成并安装本机证书，再到 iOS「设置 → 通用 → 关于本机 → 证书信任设置」开启完全信任。
3. **打开开关验收**：确认 Quantumult X 主界面的 **「重写」** 和 **「MitM」** 开关均已开启，杀掉知乎后台重开，验收开屏、首页推荐流（含视频播放）、回答之间及回答底部广告。

以后电脑端更新规则并推到 GitHub 后，**手机只需在 QX 点一下「更新远程重写」即可生效，无需重新导入 `.conf`**。

---

## 三、私下分享与安全边界

- 给第二台手机分享时，只分享 `--fresh-certificate` 生成的配置（已清除个人 MITM 证书与口令），通过 iCloud「仅受邀人 + 仅查看」传递，对方自行生成证书即可。
- 节点订阅链接、密码、证书、口令与抓包原件均严格保存在仓库外；每次提交前运行脱敏检查：

```powershell
& "$env:LOCALAPPDATA\iPhoneCapture\venv\Scripts\python.exe" capture/rule_sync.py check-secrets
git diff --cached --stat
```

## 上游归属

固定版本上游分流与重写快照来自 [hwind2021/QuantumultX-AdBlock-CN](https://github.com/hwind2021/QuantumultX-AdBlock-CN) 与 [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script)（锁定提交与哈希见 [scripts/sources.json](scripts/sources.json)）；历史归档脚本 [scripts/zhihu.js](scripts/zhihu.js) 许可见 [scripts/LICENSE.app2smile.txt](scripts/LICENSE.app2smile.txt)。
