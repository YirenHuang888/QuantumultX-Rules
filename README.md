# Quantumult X 个人规则

电脑端维护个人规则和固定版本的上游快照，两台手机从「文件」导入完整配置。GitHub 上的改动需要重新生成并导入才会生效。节点订阅仍由 Quantumult X 单独更新。

| 文件 | 用途 |
| --- | --- |
| [filter/filter.list](filter/filter.list) | 个人域名拦截和 btrace.qq.com 直连例外 |
| [rewrite/rewrite.conf](rewrite/rewrite.conf) | 知乎重写和对应的 MITM 域名 |
| [scripts/zhihu.js](scripts/zhihu.js) | 固定版知乎脚本，放在手机的 Scripts 目录 |
| [scripts/sources.json](scripts/sources.json) | 四份上游规则的固定提交和 SHA-256 |
| [scripts/build_config.py](scripts/build_config.py) | 从公开规则、固定快照和私有底稿生成配置 |
| [config.example.conf](config.example.conf) | 无节点凭据的基础样例，兜底走直连 |
| [capture/README.md](capture/README.md) | iPhone 本机抓包、批次比较和候选规则验证 |

## 日常维护

1. 在 VS Code 编辑分流和重写文件，保留直连例外的顺序。
2. 在仓库目录用 Python 3.10 或更新版本执行下方命令。私有底稿、快照缓存及生成结果都在仓库外。
3. 用自己的手机通过下面的测试清单，再发布本次规则更新并分享新的配置。记录已通过测试的 Git 提交和对应的私有备份。
4. 更新上游前先对比差异与许可，再改快照清单中的提交和校验值。构建时只下载缺失的固定快照，校验失败会停止。

~~~powershell
python scripts/build_config.py --base ../fack-ads-private/local-first/base.private.conf --cache ../fack-ads-private/upstream-20261202 --output ../fack-ads-private/local-first/config.phone.conf
python scripts/build_config.py --base ../fack-ads-private/local-first/base.private.conf --cache ../fack-ads-private/upstream-20261202 --output ../fack-ads-private/local-first/config.share.conf --fresh-certificate
git diff --cached --stat
git diff --cached
~~~

## 手机导入和验证

1. 在 Quantumult X 的「配置文件」里导出当前配置作为回退备份。
2. 把 <code>zhihu.js</code> 放到「文件 → 我的 iPhone → Quantumult X → Scripts」。使用 iCloud 模式时，放到 iCloud Drive 下对应的 Scripts 目录。
3. 点 Quantumult X 右下角风车，选择「配置文件 → 导入配置」，从「文件」选择本机的完整配置。
4. 在 Quantumult X 的「MITM」中生成并安装本机证书。到「设置 → 通用 → 关于本机 → 证书信任设置」开启完全信任，再回到 Quantumult X 打开重写和 MITM。自己的旧证书已信任且有效时，可以继续配合自用配置使用。 [Apple 证书信任说明](https://support.apple.com/zh-cn/102390)
5. 依次验证节点、国内网页、局域网、知乎开屏、首页推荐内容与视频、回答底部及回答间广告。<code>prefetch</code> 规则已由使用者实测屏蔽回答底部的第三方广告卡片，回答间广告只有初测记录。

2026-12-02，使用者在 iPhone 启用了 [单文件测试版](https://github.com/YirenHuang888/QuantumultX-Rules/blob/d85e9ad62d776c23269688263d7ddb9c663adc0e/rewrite/zhihu-inline-test.snippet)，确认知乎开屏广告被屏蔽。正式规则已采用该版本的开屏条目，需要 Quantumult X 1.5.3 或更新版本。

## 私下分享

把去掉 MITM 证书和口令的分享包放进 iCloud 云盘。在「文件」的分享选项里设为「仅受邀人」和「仅查看」，邀请对方自己的 Apple 账户。对方下载解压后按上方流程导入，并单独生成自己的证书。分享配置仍含节点订阅凭据，访问范围以受邀账户为限。 [Apple 文件分享说明](https://support.apple.com/zh-cn/guide/iphone/iph17f9f92a6/ios)

GitHub 私有 Raw 需要访问权限，内容 API 的下载地址会过期。此流程使用 iPhone 的「文件」和受邀共享。 [GitHub 内容 API](https://docs.github.com/en/rest/repos/contents)

## 排查和回退

- 节点不可用时，检查订阅是否导入、解析器是否可达，以及当前策略组实际选择的节点。
- 知乎脚本找不到时，核对文件名和 Scripts 目录。重写未命中时，检查 MITM 信任、重写开关和活动记录。
- 有网页或 App 异常时，查看它实际命中的分流策略。规则快照保留了原来的广告和直连重叠项，合并后优先级以手机记录为准。
- 如果影响使用，先导入上一次在手机上确认可用的私有备份。电脑上可以运行 <code>git restore --source=&lt;已验证提交&gt; -- filter/filter.list rewrite/rewrite.conf scripts</code> 恢复相应版本，再用该版本的快照清单重新生成。

## 上游与提交边界

知乎重写只调用 [app2smile](https://github.com/app2smile/rules/blob/df6366a7024e0b3f0aa3510c5b791eea6f3cba89/js/zhihu.js) 的首页推荐和悬浮框两个入口。脚本的 MIT 许可及署名见 [许可证](scripts/LICENSE.app2smile.txt)。其余固定规则来自 [hwind2021](https://github.com/hwind2021/QuantumultX-AdBlock-CN) 和 [blackmatrix7](https://github.com/blackmatrix7/ios_rule_script)，完整快照保存在仓库外。

节点订阅链接、节点密码、证书、口令和抓包原件保存在仓库外。提交前逐项查看暂存文件。
