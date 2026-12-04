# Quantumult X 个人配置与规则

自用（兼顾对象手机）的 Quantumult X 配置构建脚本与规则托管仓库。

- 建这个仓库的主要目的，是把自用小众规则放到 GitHub 上，方便 Quantumult X 在 `[filter_remote]` / `[rewrite_remote]` 里直接填链接自动更新。
- 热门 App 的去广告重写与通用广告拦截直接引用社区现成规则（墨鱼、AdRules 等），不再重复造轮子；这里只按需补自己用到的站点规则，并去掉不需要的多层分流策略组。
- [config.example.conf](config.example.conf) 是去掉机场订阅与 MITM 私钥后的脱敏模板，有需要可自取参考；整体以个人和对象的日常使用习惯为准，不做通用适配。

## 目录说明

| 路径 | 说明 |
| :--- | :--- |
| [config.example.conf](config.example.conf) | 脱敏后的配置模板（由脚本自动生成，不含机场订阅和 MITM 证书） |
| [scripts/sources.json](scripts/sources.json) | 统一清单：基础参数、DNS、远程分流/重写链接与交互任务 |
| [scripts/build_config.py](scripts/build_config.py) | 读取清单与仓库外私有凭证，按需生成自用版、对象版与公开模板 |
| [filter/direct-cn.list](filter/direct-cn.list) | 单条国内直连合集（合并固定版 `China.list` + 微信独有补充域名 + 末尾 `geoip, cn, direct`，共 3,760 条） |
| [filter/nhentai.list](filter/nhentai.list) / [rewrite/nhentai.conf](rewrite/nhentai.conf) | 现役自用补位规则（nhentai 广告与弹窗拦截） |
| [filter/zhihu.list](filter/zhihu.list) / [rewrite/zhihu.conf](rewrite/zhihu.conf) / [scripts/zhihu.js](scripts/zhihu.js) / [filter/ads-sdk.list](filter/ads-sdk.list) / [filter/geoip-cn.list](filter/geoip-cn.list) | 之前留存的备用规则文件（当前默认配置已改用上游重写与合并后的 `direct-cn.list`） |
| [capture/README.md](capture/README.md) | 本地 Windows + iPhone 抓包与规则调试笔记 |

## 配置简述

- **策略组**：删掉了苹果服务、国际媒体、全球加速、兜底分流等独立策略组，只留一个主入口 **`节点选择`**，包含 `🇯🇵 日本优选`、`🇺🇸 美国优选`、`🇸🇬 新加坡优选` 和全节点延迟优选 **`⚡ 自动最快`**（正则自动排除机场的剩余流量/到期时间等信息节点）。
- **分流**：`[filter_remote]` 仅保留 4 条——广告修正、域名去广告、自用 `nhentai` 补位和单条国内直连合集（[filter/direct-cn.list](filter/direct-cn.list)），其余流量走 `节点选择`。
- **重写**：保留上游全套远程重写开关 + 自用补位，具体用不到的 App 直接在手机 QX 里手动关开关即可。

## 公私隔离与构建

机场订阅链接和 MITM 证书不放进公开仓库，统一放在仓库外 `../fack-ads-private/secrets.conf`：

```ini
[server_remote]
https://your-airport.example/subscribe?token=REPLACE_ME, tag=我的机场, update-interval=172800, opt-parser=true, enabled=true

[mitm]
# 填入从旧配置导出的口令与证书正文后取消注释：
# passphrase = <你的口令>
# p12 = <你的 Base64 证书内容>
```

根据需要从同一份清单构建三个版本：

| 目标 | 输出路径 | 机场订阅 | MITM 证书 | PC-Lab 调试 | 默认策略 | 是否入公开库 |
| :--- | :--- | :---: | :---: | :---: | :--- | :---: |
| `me`（自用） | `../fack-ads-private/dist/config.me.conf` | 有 | 有 | 有（默认关） | `🇯🇵 日本优选` | 否 |
| `partner`（对象） | `../fack-ads-private/dist/config.partner.conf` | 有 | 无 | 无 | `⚡ 自动最快` | 否 |
| `public`（公开模板） | [config.example.conf](config.example.conf) | 无 | 无 | 无 | `🇯🇵 日本优选` | 是 |

常用命令：

```powershell
# 一次更新全部三份配置
python scripts/build_config.py --build-all

# 单独生成某一版（public 不依赖 secrets.conf）
python scripts/build_config.py --target public
python scripts/build_config.py --target me
python scripts/build_config.py --target partner
```

> 平时只改公开库里的单个 `filter/` 或 `rewrite/` 文件时，推送后手机端刷新远程资源即可，不用重新构建导入主配置。私有目录 `../fack-ads-private/` 可按需单独做本地/私有库备份。

## 手机导入备忘

1. 导入对应的 `.conf`（建议导入前先在 QX 导出旧配置备份）。
2. 先点「更新全部节点资源」，再点「更新全部远程分流」和「更新全部远程重写」。
3. 自用版沿用旧证书无需重装；对象版或新设备需在 QX「MITM」中生成并安装证书，再于 iOS「设置 → 通用 → 关于本机 → 证书信任设置」开启完全信任，最后确认主界面的「重写」和「MitM」开关已打开。

## 提交前检查

`build_config.py` 默认禁止将 `me` / `partner` 输出到公开仓库内；每次提交前再跑一遍敏感信息扫描：

```powershell
& "$env:LOCALAPPDATA\iPhoneCapture\venv\Scripts\python.exe" capture/rule_sync.py check-secrets
git status --short
```

## 引用的上游来源

- 去广告重写与修正规则：[@ddgksf2013（墨鱼）](https://t.me/ddgksf2021)、[Cats-Team/AdRules](https://github.com/Cats-Team/AdRules)、[@app2smile](https://github.com/app2smile/rules)、[@chavyleung](https://github.com/chavyleung/scripts)
- 资源解析器与节点查询脚本：[KOP-XIAO/QuantumultX](https://github.com/KOP-XIAO/QuantumultX)
- 国内直连规则基线：[blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script)（`China.list` 与 `WeChat.list` 补充域名）
- 备用知乎脚本许可：[scripts/LICENSE.app2smile.txt](scripts/LICENSE.app2smile.txt)
