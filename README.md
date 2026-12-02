# Quantumult X 个人规则

支持「极简远程订阅版（推荐）」与「全离线打包版」两种生成方式，**无需往手机 `Scripts` 目录手动复制任何脚本文件**（需 Quantumult X 1.5.3+）。

| 文件 | 用途 |
| --- | --- |
| [config.example.conf](config.example.conf) | **完整逐行注释的脱敏远程订阅模板**（按模块和用途分组，补上机场即可直接导入） |
| [filter/filter.list](filter/filter.list) | 本地分流规则：知乎 HTTPDNS 拦截、nhentai 广告域名拦截、`btrace.qq.com` 直连例外 |
| [rewrite/rewrite.conf](rewrite/rewrite.conf) | 知乎去广告重写（8 条规则：禁 HTTPDNS、SDK 预加载、开屏、推荐流、悬浮窗、热榜、回答间、回答底部） |
| [rewrite/nhentai.conf](rewrite/nhentai.conf) | nhentai 弹窗广告源头拦截（阻断 `/api/v2/zones/(i\|h\|pu)` 弹窗调度、上报与跳转接口） |
| [scripts/zhihu.js](scripts/zhihu.js) | 知乎大响应体（~430 KB 首页推荐流与悬浮层）远程脚本，由 `rewrite.conf` 通过 HTTPS URL 自动拉取缓存 |
| [scripts/sources.json](scripts/sources.json) | 四份上游规则的固定提交与 SHA-256 校验值 |
| [scripts/build_config.py](scripts/build_config.py) | 结合仓库外私有底稿生成极简版（`--mode remote`）或全离线打包版（`--mode local`） |
| [capture/README.md](capture/README.md) | iPhone 无缝抓包、热加载试规则与本地 HTTPS 验收 |

---

## 一、直接使用带注释的模板（适合分享或从零配置）

直接查看或下载 [config.example.conf](config.example.conf)：
- 所有区域与每一条规则均已附带中文用途注释，并在 `[filter_local]` 中按「知乎相关 / nhentai 相关 / 第三方软件兼容 / QX 自带内网直连 / 国内与兜底」分组；
- 导入 Quantumult X 后，在 `[server_remote]` 填入自己的节点订阅，更新全部远程资源并生成信任 MITM 证书即可。

---

## 二、通过脚本生成私有配置

私有底稿（含节点订阅与 MITM 证书）及生成结果始终放在公开仓库外（如 `../fack-ads-private/local-first/`）：

```powershell
# 1) 自用极简版（附带 PC-Lab 抓包调试开关，保留现有证书）
python scripts/build_config.py --mode remote --include-lab `
  --base ../fack-ads-private/local-first/base.private.conf `
  --output ../fack-ads-private/local-first/config.clean.conf

# 2) 从零部署 / 分享给第二台手机的极简版（去掉旧证书与调试节点）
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

## 三、从零开始在手机上配齐（3 步）

> 无需往手机 `Scripts` 目录拷任何本地脚本文件：小响应体接口走原生 `reject-dict` / `jsonjq-response-body`，首页 430 KB 推荐流与悬浮层通过远程 HTTPS URL 自动拉取 [scripts/zhihu.js](scripts/zhihu.js)。

1. **导入配置**：在 Quantumult X 点右下角风车 →「配置文件」→ 先导出当前配置作备份 → 再点「导入配置」选择配置文件。
2. **拉取远程规则与信任证书**：
   - 点「更新全部节点资源 / 远程分流 / 远程重写」，QX 会自动拉取远程规则与脚本；
   - 新设备请在「MITM」中生成并安装本机证书，再到 iOS「设置 → 通用 → 关于本机 → 证书信任设置」开启完全信任。
3. **打开开关验收**：确认 Quantumult X 主界面的 **「重写」** 和 **「MitM」** 开关均已开启，杀掉知乎后台重开，验收开屏、首页推荐流、热榜、回答之间及回答底部广告。

---

## 四、私下分享与安全边界

- 给第二台手机分享时，只分享 `--fresh-certificate` 生成的配置（已清除个人 MITM 证书与口令）；对外分享请使用脱敏后的 [config.example.conf](config.example.conf)（不含机场订阅）。
- 节点订阅链接、密码、证书、口令与抓包原件均严格保存在仓库外；每次提交前运行脱敏检查：

```powershell
& "$env:LOCALAPPDATA\iPhoneCapture\venv\Scripts\python.exe" capture/rule_sync.py check-secrets
git diff --cached --stat
```

## 上游归属

固定版本上游分流与重写快照来自 [hwind2021/QuantumultX-AdBlock-CN](https://github.com/hwind2021/QuantumultX-AdBlock-CN) 与 [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script)（锁定提交与哈希见 [scripts/sources.json](scripts/sources.json)）；知乎脚本 [scripts/zhihu.js](scripts/zhihu.js) 许可见 [scripts/LICENSE.app2smile.txt](scripts/LICENSE.app2smile.txt)。
