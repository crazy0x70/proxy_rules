# Proxy Rules

面向 **Mihomo / OpenClash**、**Loon**、**Quantumult X** 的多客户端网络分流规则库。内置 **25 个按优先级严格排序与去重的规则分类**，以及独立的 **`FakeIPFilter`（Fake-IP 过滤）** 规则集，每日定时自动同步更新并通过全量语法与去重校验。

## 核心特性

- **多客户端原生适配**：同一套核心规则自动渲染为 Mihomo（`classical` / `domain` / `ip`）、Loon 与 Quantumult X 原生格式，开箱即用。
- **类内深度优化**：自动执行精确去重、域名后缀包含收敛（Domain Suffix Subsumption）以及 IPv4 / IPv6 CIDR 网段合并折叠。
- **跨类严格优先级裁决**：按 `1 → 25` 优先级顺序消除跨分类重叠与冲突，兼顾命中精度与运行效率。
- **双分支轻量化发布**：`main` 分支维护构建流水线与静态本地规则；`release` 分支以单提交覆盖方式专门发布纯净的 `dist/` 规则产物，避免仓库体积膨胀，订阅链接永久稳定。
- **每日自动同步**：每日北京时间 **07:30**（UTC 23:30）通过 GitHub Actions 自动更新、校验并发布最新规则。

## 产物目录结构（`release` 分支）

```text
dist/
├── mihomo/
│   ├── classical/<分类名>.yaml    # behavior: classical（包含全部支持的规则类型）
│   ├── domain/<分类名>.yaml       # behavior: domain（DOMAIN 与 +.DOMAIN-SUFFIX，YAML 格式）
│   ├── domain/<分类名>.txt        # behavior: domain（纯文本格式）
│   ├── ip/<分类名>.yaml           # behavior: ipcidr（折叠后的 IPv4/IPv6 CIDR，YAML 格式）
│   ├── ip/<分类名>.txt            # behavior: ipcidr（纯文本格式）
│   ├── fakeip-filter.yaml        # Mihomo dns.fake-ip-filter（YAML payload 格式）
│   └── fakeip-filter.list        # Mihomo dns.fake-ip-filter（纯文本列表格式）
├── loon/
│   ├── <分类名>.list              # Loon 远程规则集格式
│   └── fakeip-filter.conf        # Loon [General] real-ip 排除列表
└── quantumultx/
    ├── <分类名>.list              # Quantumult X 分流规则（默认策略标签为 <分类名>）
    └── fakeip-filter.conf        # Quantumult X [general] dns_exclusion_list 排除列表
```

## 25 类规则分类与优先级

优先级按编号 `1`（最高）至 `25`（最低）排序，建议在客户端按相同顺序编排分流策略：

| 优先级 | 分类名称 | 说明 | 推荐策略 |
|---:|---|---|---|
| 1 | `Private` | 局域网、回环地址、内网保留段与本地服务 | `DIRECT` |
| 2 | `Advertising` | 广告、跟踪器、遥测与钓鱼拦截 | `REJECT` |
| 3 | `EncryptedDNS` | DoH / DoT 等加密 DNS 服务域名与节点 | 按需分流 |
| 4 | `AppleCN` | Apple 中国大陆直连与 CDN 服务 | `DIRECT` |
| 5 | `GoogleCN` | Google 中国大陆直连服务与 CDN | `DIRECT` |
| 6 | `Direct` | 常见国内直连、下载加速、游戏下载 CDN 与 IPTV | `DIRECT` |
| 7 | `Speedtest` | 测速服务与节点 | 按需分流 |
| 8 | `AI` | 主流海外 AI 平台、API、模型接口与相关客户端 | `AI 专用节点` |
| 9 | `Telegram` | Telegram 域名、IP 网段与 ASN | `Telegram / Proxy` |
| 10 | `GitHub` | GitHub 主站、API、Raw 与 Releases 资源 | `Proxy` |
| 11 | `Dev` | 开发者工具、代码托管、容器镜像与包管理器 | `Proxy` |
| 12 | `YouTube` | YouTube 视频与相关静态资源 | `YouTube / Proxy` |
| 13 | `Netflix` | Netflix 流媒体与节点 IP | `Netflix / Proxy` |
| 14 | `Disney` | Disney+ 流媒体服务 | `Disney / Proxy` |
| 15 | `Spotify` | Spotify 音乐流媒体 | `Spotify / Proxy` |
| 16 | `TikTok` | TikTok 国际版服务 | `TikTok / Proxy` |
| 17 | `Streaming` | HBO、Prime Video、巴哈姆特、Emby 等综合流媒体 | `Streaming / Proxy` |
| 18 | `SocialMedia` | X (Twitter)、Facebook、Instagram 等国际社交与通讯 | `Proxy` |
| 19 | `Google` | Google 国际服务、搜索、云与核心 IP 段 | `Proxy` |
| 20 | `Apple` | Apple 国际服务、iCloud Private Relay 与系统更新 | `Apple / Proxy` |
| 21 | `Microsoft` | Microsoft、OneDrive 与相关云服务 | `Microsoft / Proxy` |
| 22 | `Games` | Steam 及各类国际游戏平台 | `Games / Proxy` |
| 23 | `Finance` | PayPal、加密货币交易与跨境金融电商 | `Proxy` |
| 24 | `Proxy` | 通用海外代理、新闻媒体、Cloudflare 与学术资源 | `Proxy` |
| 25 | `China` | 中国大陆域名与 IPv4/IPv6 地址段 | `DIRECT` |

> 另有正交于上述 25 类的 **`FakeIPFilter`** 规则集，用于避免局域网、NTP、STUN、在线游戏、银行与特定本地服务在 Fake-IP 模式下解析异常。详细架构与去重算法见 [docs/architecture.md](docs/architecture.md)。

## 客户端使用说明

### 1. Mihomo / OpenClash

在 `rule-providers` 中按需引用 `release` 分支的 `classical`、`domain` 或 `ip` 规则集：

```yaml
rule-providers:
  Private:
    type: http
    behavior: classical
    format: yaml
    url: https://raw.githubusercontent.com/crazy0x70/proxy_rules/release/dist/mihomo/classical/Private.yaml
    path: ./ruleset/Private.yaml
    interval: 86400

  Advertising:
    type: http
    behavior: domain
    format: yaml
    url: https://raw.githubusercontent.com/crazy0x70/proxy_rules/release/dist/mihomo/domain/Advertising.yaml
    path: ./ruleset/Advertising.yaml
    interval: 86400

  AI:
    type: http
    behavior: classical
    format: yaml
    url: https://raw.githubusercontent.com/crazy0x70/proxy_rules/release/dist/mihomo/classical/AI.yaml
    path: ./ruleset/AI.yaml
    interval: 86400

  Telegram:
    type: http
    behavior: classical
    format: yaml
    url: https://raw.githubusercontent.com/crazy0x70/proxy_rules/release/dist/mihomo/classical/Telegram.yaml
    path: ./ruleset/Telegram.yaml
    interval: 86400

  ChinaDomain:
    type: http
    behavior: domain
    format: yaml
    url: https://raw.githubusercontent.com/crazy0x70/proxy_rules/release/dist/mihomo/domain/China.yaml
    path: ./ruleset/ChinaDomain.yaml
    interval: 86400

  ChinaIP:
    type: http
    behavior: ipcidr
    format: yaml
    url: https://raw.githubusercontent.com/crazy0x70/proxy_rules/release/dist/mihomo/ip/China.yaml
    path: ./ruleset/ChinaIP.yaml
    interval: 86400
```

**Fake-IP 过滤规则**：可直接引用或导入至 `dns.fake-ip-filter`：
- YAML 格式：`https://raw.githubusercontent.com/crazy0x70/proxy_rules/release/dist/mihomo/fakeip-filter.yaml`
- 列表格式：`https://raw.githubusercontent.com/crazy0x70/proxy_rules/release/dist/mihomo/fakeip-filter.list`

---

### 2. Loon

在 `[Rule]` 中通过 `RULE-SET` 订阅 `dist/loon/<分类名>.list`：

```ini
[Rule]
RULE-SET,https://raw.githubusercontent.com/crazy0x70/proxy_rules/release/dist/loon/Private.list,DIRECT
RULE-SET,https://raw.githubusercontent.com/crazy0x70/proxy_rules/release/dist/loon/Advertising.list,REJECT
RULE-SET,https://raw.githubusercontent.com/crazy0x70/proxy_rules/release/dist/loon/AppleCN.list,DIRECT
RULE-SET,https://raw.githubusercontent.com/crazy0x70/proxy_rules/release/dist/loon/GoogleCN.list,DIRECT
RULE-SET,https://raw.githubusercontent.com/crazy0x70/proxy_rules/release/dist/loon/Direct.list,DIRECT
RULE-SET,https://raw.githubusercontent.com/crazy0x70/proxy_rules/release/dist/loon/AI.list,AI
RULE-SET,https://raw.githubusercontent.com/crazy0x70/proxy_rules/release/dist/loon/Telegram.list,Proxy
RULE-SET,https://raw.githubusercontent.com/crazy0x70/proxy_rules/release/dist/loon/Proxy.list,Proxy
RULE-SET,https://raw.githubusercontent.com/crazy0x70/proxy_rules/release/dist/loon/China.list,DIRECT
```

**Fake-IP 过滤（Real-IP 排除）**：从以下文件复制 `real-ip` 列表到 `[General]` 配置段：
- https://raw.githubusercontent.com/crazy0x70/proxy_rules/release/dist/loon/fakeip-filter.conf

---

### 3. Quantumult X

在 `[filter_remote]` 中订阅 `dist/quantumultx/<分类名>.list`（每条规则默认带有 `<分类名>` 策略标签，可通过 `force-policy=` 覆盖为你的策略组名称）：

```ini
[filter_remote]
https://raw.githubusercontent.com/crazy0x70/proxy_rules/release/dist/quantumultx/Private.list, tag=Private, force-policy=direct, enabled=true
https://raw.githubusercontent.com/crazy0x70/proxy_rules/release/dist/quantumultx/Advertising.list, tag=Advertising, force-policy=reject, enabled=true
https://raw.githubusercontent.com/crazy0x70/proxy_rules/release/dist/quantumultx/AppleCN.list, tag=AppleCN, force-policy=direct, enabled=true
https://raw.githubusercontent.com/crazy0x70/proxy_rules/release/dist/quantumultx/GoogleCN.list, tag=GoogleCN, force-policy=direct, enabled=true
https://raw.githubusercontent.com/crazy0x70/proxy_rules/release/dist/quantumultx/Direct.list, tag=Direct, force-policy=direct, enabled=true
https://raw.githubusercontent.com/crazy0x70/proxy_rules/release/dist/quantumultx/AI.list, tag=AI, force-policy=AI, enabled=true
https://raw.githubusercontent.com/crazy0x70/proxy_rules/release/dist/quantumultx/Telegram.list, tag=Telegram, force-policy=Proxy, enabled=true
https://raw.githubusercontent.com/crazy0x70/proxy_rules/release/dist/quantumultx/Proxy.list, tag=Proxy, force-policy=Proxy, enabled=true
https://raw.githubusercontent.com/crazy0x70/proxy_rules/release/dist/quantumultx/China.list, tag=China, force-policy=direct, enabled=true
```

**Fake-IP 过滤（DNS 排除列表）**：从以下文件复制 `dns_exclusion_list` 到 `[general]` 配置段：
- https://raw.githubusercontent.com/crazy0x70/proxy_rules/release/dist/quantumultx/fakeip-filter.conf

## 本地构建与维护

需要 Python 3.10+ 与 `PyYAML`（外部同步源配置与清洗策略通过本地未提交的 `config/` 或 GitHub Repository Secrets 注入）：

```bash
# 拉取同步源并构建产物
python3 scripts/build_rules.py --fetch

# 基于本地缓存执行离线确定性构建
python3 scripts/build_rules.py --offline

# 临时目录试运行（不修改 dist/ 与 reports/）
python3 scripts/build_rules.py --offline --dry-run

# 执行语法、覆盖率、冲突与防泄漏全量校验
python3 scripts/validate_rules.py

# 运行单元测试
python3 -m unittest discover -s tests -v
```
