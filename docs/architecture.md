# 架构设计与规则合并规范

## 1. 设计目标

本项目构建了一套面向 **Mihomo / OpenClash**、**Loon**、**Quantumult X** 的自动化多客户端代理分流规则流水线，核心工程保证如下：

- **25 类严格优先级主干 + 独立 Fake-IP 过滤**：按固定优先级顺序消除跨类重叠，避免同一域名或网段在多个策略分组中反复命中。
- **确定性去重与收敛**：支持类内精确去重、域名后缀包含收敛（Domain Suffix Subsumption）及 IPv4 / IPv6 CIDR 连续网段合并折叠。
- **本地静态种子固化**：`seeds/ai.yaml` 与 `seeds/fakeip-filter.list` 以本地静态资产维护，永远不纳入每日远程拉取队列，并在合并过程中保证 100% 语义覆盖。
- **配置隔离与日志脱敏**：外部同步源清单与清洗策略仅保存在本地未跟踪配置或 GitHub Actions 加密 Secrets 中，CI 运行日志自动注册脱敏掩码且异常信息绝不输出原始 URL 或主机名。
- **双分支轻量化发布**：`main` 分支仅维护构建脚本、种子与构建清单（`reports/manifest.json`）；`release` 分支以单次 `--orphan` 提交覆盖发布纯净的 `README.md` 与 `dist/` 产物，防止大体积规则日积月累造成 `.git` 历史膨胀。

---

## 2. 25 类分流主干与优先级顺序

跨分类冲突严格按照优先级 `1`（最高）至 `25`（最低）裁决，高优先级分类胜出（`AI` 本地固定种子规则除外）：

1. `Private`（局域网与保留网段）
2. `Advertising`（广告、跟踪与钓鱼拦截）
3. `EncryptedDNS`（DoH / DoT 加密 DNS）
4. `AppleCN`（Apple 中国大陆直连与 CDN）
5. `GoogleCN`（Google 中国大陆直连）
6. `Direct`（国内直连、下载加速与游戏 CDN）
7. `Speedtest`（测速服务）
8. `AI`（海外 AI 服务与本地固定种子）
9. `Telegram`（Telegram 域名、IP 与 ASN）
10. `GitHub`（GitHub 核心服务）
11. `Dev`（开发平台、镜像与包管理）
12. `YouTube`（YouTube 服务）
13. `Netflix`（Netflix 服务）
14. `Disney`（Disney+ 服务）
15. `Spotify`（Spotify 服务）
16. `TikTok`（TikTok 服务）
17. `Streaming`（综合流媒体）
18. `SocialMedia`（国际社交与通讯）
19. `Google`（Google 国际服务与网段）
20. `Apple`（Apple 国际服务与 Private Relay）
21. `Microsoft`（Microsoft 与 OneDrive）
22. `Games`（Steam 及国际游戏平台）
23. `Finance`（PayPal、加密货币与跨境电商）
24. `Proxy`（通用海外代理与学术/新闻站点）
25. `China`（中国大陆域名与 IPv4 / IPv6 网段）

独立正交产物：**`FakeIPFilter`**（不参与 25 类跨类裁决，单独生成各客户端的 Fake-IP / Real-IP / DNS 排除配置）。

---

## 3. 规范化、去重与冲突裁决流程

### 3.1 解析与规范化（`scripts/rule_parser.py`）
- 统一去除 UTF-8 BOM、CRLF 行尾与行内注释（保留 `DOMAIN-REGEX` 中合法的正则内容）。
- 支持多格式输入适配器：`classical`、`yaml_payload`、`mihomo_domainset`、`mihomo_ipset` 及 Fake-IP 列表格式。
- 域名类型统一转小写并去除尾部点号；IPv4 / IPv6 地址段经 `ipaddress.ip_network(..., strict=False)` 规范化并补齐 `no-resolve`；`IP-ASN` 校验正整数并补齐 `no-resolve`；`DEST-PORT` / `IP6-CIDR` 统一映射为标准内部类型 `DST-PORT` / `IP-CIDR6`。
- 清洗一切来源水印、金丝雀规则、URL 残留与受限标识。

### 3.2 类内去重（`scripts/rule_merger.py`）
1. **精确去重**：按 `(rule_type, value)` 去重并优先保留 `pinned=True` 标记。
2. **域名后缀包含收敛**：若 `DOMAIN-SUFFIX,example.com` 已存在，则自动移除被其覆盖的 `DOMAIN,example.com`、`DOMAIN,a.example.com` 及更窄后缀 `DOMAIN-SUFFIX,sub.example.com`。
3. **IP 网段折叠**：使用 `ipaddress.collapse_addresses` 对 IPv4 与 IPv6 CIDR 执行连续与包含网段折叠。

### 3.3 跨类优先级与 AI 种子固定策略
- 按 `1 → 25` 顺序维护全局已占用索引（精确键、域名后缀集、IPv4/IPv6 前缀树索引）。
- 低优先级分类中若出现已被高优先级分类精确匹配或包含覆盖的条目，自动剔除并计入 `reports/manifest.json` 冲突统计。
- **`AI` 固定种子保护**：所有来自 `seeds/ai.yaml` 的有效规则（`pinned=True`）在 `AI` 分类中无条件保留，不因前置分类覆盖而被误删，确保语义覆盖率恒为 100%。

---

## 4. 多客户端产物渲染（`scripts/client_renderers.py`）

| 客户端目标 | 输出路径 | 规则类型支持与转换规则 |
|---|---|---|
| **Mihomo `classical`** | `dist/mihomo/classical/<Cat>.yaml` | 支持 `DOMAIN*`、`IP-CIDR*`、`IP-ASN`、`PROCESS-NAME`、`SRC-PORT`、`DST-PORT`（跳过 `USER-AGENT`） |
| **Mihomo `domain`** | `dist/mihomo/domain/<Cat>.{yaml,txt}` | 仅提取 `DOMAIN`（原样）与 `DOMAIN-SUFFIX`（转为 `+.domain`） |
| **Mihomo `ip`** | `dist/mihomo/ip/<Cat>.{yaml,txt}` | 仅提取折叠后的 `IP-CIDR` 与 `IP-CIDR6` 纯网段 |
| **Mihomo Fake-IP** | `dist/mihomo/fakeip-filter.{yaml,list}` | 完整保留全部有效条目（含 `*`、`+.suffix` 与通配符） |
| **Loon** | `dist/loon/<Cat>.list`、`fakeip-filter.conf` | `DST-PORT` 映射为 `DEST-PORT`，跳过 `DOMAIN-REGEX`；Fake-IP 去除裸 `*` 并将 `+.domain` 展开为 `domain, *.domain` 写入 `[General] real-ip` |
| **Quantumult X** | `dist/quantumultx/<Cat>.list`、`fakeip-filter.conf` | `DOMAIN*` 映射为 `HOST*`，`IP-CIDR6` 映射为 `IP6-CIDR`，附加 `<Cat>` 策略标签与 `no-resolve`（跳过 `DOMAIN-REGEX`、`PROCESS-NAME`、`SRC-PORT`、`DST-PORT`）；Fake-IP 展开后写入 `[general] dns_exclusion_list` |

---

## 5. 自动化构建、隐私保护与校验

1. **容错拉取（`scripts/build_rules.py`）**：按主机限流（每主机最大并发 4）、支持 `429 Retry-After` 指数退避、异常时启用 `curl` 与镜像兜底、强制校验 HTTP 200 并拒绝 HTML 错误页，拉取失败采取 fail-closed 策略，绝不污染既有产物。
2. **隐私与日志防护**：同步源配置与清洗策略通过 GitHub Secrets（`UPSTREAMS_CONFIG_B64`、`SANITIZE_CONFIG_B64`）在运行时解码至 `$RUNNER_TEMP`，通过 `scripts/ci_mask_secrets.py` 注册 `::add-mask::`，且全部报错信息仅打印脱敏编号（如 `src#012[AI/classical]`），作业结束后通过 `if: always()` 清除临时文件。
3. **自动化质量门禁（`scripts/validate_rules.py`）**：校验 179 个多客户端文件语法、AI 与 Fake-IP 种子 100% 语义覆盖、25 类跨类无重叠不变量、全仓零敏感词与零来源泄露以及工作流配置合规性。
