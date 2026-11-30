# PIVOT-1.1 — 五种典型部署场景需求

**原则**：不把五个场景揉成“要求所有保证的超级系统”。每个场景单独列出威胁、信任组件、公开/隐藏信息、陌生验证、在线撤销、执行端可信、ZKP 增益与成本。  
**记号**：`YES / PARTIAL / NO / UNKNOWN`；`I` 表示基于架构的推论，不是论文实测。

---

## S1 — 企业内部 Agent

### 场景样例

企业内部邮件/日历/CRM 助手：读取内部数据，委派格式化或摘要子任务，向用户或内部系统写回。

### 逐项需求

| 问题 | 判定 | 依据 |
|---|---|---|
| 主要威胁 | 间接提示注入、工具越权、子 Agent 权限扩大、已撤销 worker 重放 | P1 §2.2–2.3；P2 §2 |
| 信任组件 | connector/adapter、policy engine、reference monitor/gateway、底层工具与网络出口 | P1 §4.1–4.3；P2 §2–3 |
| 公开信息 | 动作类型、sink、工具名、决策日志、 denial reason | P1 §3.4、§4.1 |
| 隐藏信息 | 通常不需隐藏 principal/委托图；敏感数据与 label 不应对外披露 | P1 §4.3；`I` |
| 陌生验证 | **NO**：验证者在同一组织的网关/审计体系内 | `I` |
| 在线撤销 | **YES**：父任务取消后子任务必须立即失效 | P1 §3.6 |
| 执行端可信 | **PARTIAL**：工具调用被网关调解，但真实副作用仍由工具返回 | P1 §6 Mediation boundary |
| ZKP 增益是否值得成本 | **NO / LOW**：隐藏关系与陌生验证不是硬需求；运行时 monitor 直接有效 | `I`，基于 P1/P2 架构与 CVA/ZKM 缺少端到端成本证据 |

### 最佳位置

**方案 A（运行时优先）**：DelegateGuard 或 AgentCap。内容治理用于外部可见 sink；内部 CRM/calendar 等 sink 可保持内部。

### 失败模式

- adapter root grant 过宽时，DelegateGuard 忠实执行坏策略（P1 §5.7）。
- 未纳入 monitor 的插件或直连 socket 绕过调解（P1 §6）。
- 只看回执不看执行，会重演 P12 E2.2。

---

## S2 — 跨组织 Agent 协作

### 场景样例

组织 A 的采购 Agent 委托组织 B 的供应商 Agent 查询报价或发起受限流程；验证者不是 B 的上级，也不知道 A 的完整身份图。

### 逐项需求

| 问题 | 判定 | 依据 |
|---|---|---|
| 主要威胁 | 委托链伪造、跨组织身份关联、属性泄露、验证者需要信任对方策略引擎 | P6 §3.1；P8 §1.1 |
| 信任组件 | root credential issuer / issuance authority、凭证链密码学、撤销发布者；不共享统一 monitor | P6；P8 §7 |
| 公开信息 | 凭证有效、来自某 root、未撤销、在剩余权限内、未过期；其余按披露策略 | P8 §1.1 |
| 隐藏信息 | principal 身份、委托图、属性/策略参数、原始额度/历史 | P6 §3.1；P8 §1.1/§4.6 |
| 陌生验证 | **YES**：验证者不在签发方联邦内 | P8 §1.1 stranger verifiability；P6 CredVerify |
| 在线撤销 | **PARTIAL**：规范支持 principal-only revocation，但跨组织状态新鲜性仍依赖发布与检查点 | P8 §7；P9 §1 ownership |
| 执行端可信 | **NO（关系层）**：凭证证明不保证对方后端真的按请求执行 | P10 Eq.(8)；P12 |
| ZKP 增益是否值得成本 | **YES（关系层）**：若隐藏身份/关系且陌生验证是硬需求，ZKP/匿名凭证不可替代；但仍无端到端成本证据 | `I`，基于 P6/P8；成本 `UNKNOWN` |

### 最佳位置

**方案 B（密码学隐私优先）**：DAC 负责隐藏合法链，ZKM base 负责隐藏额度/状态与守恒；CVA 提供请求绑定问题定义。ZKM-NF 是非金融扩展方向但 `reserved`。

### 失败模式

- ZKM base self-issued 不证明外部主体真正授权；需 credential-bound issuance 或外部 issuer。
- holder 可走普通 ZKA transfer 绕过 mandate（P8 §1.3）。
- 陌生验证者仍需信任撤销发布者/状态根新鲜性。

---

## S3 — 高合规要求工作流

### 场景样例

跨部门处理合规数据：需要证明数据来源、用途、处理者权限链与撤销状态，同时避免把完整策略、客户身份或内部路径暴露给外部审阅方。

### 逐项需求

| 问题 | 判定 | 依据 |
|---|---|---|
| 主要威胁 | 合法 sink 上泄露秘密内容、策略过宽、审计日志可伪造、隐藏字段低熵字典攻击 | P1 Proposition 1；P9 §3.2 |
| 信任组件 | connector/label owner、workflow schema、auditor、backend/resource owner、内容治理组件 | P1 §4.3；P9 §1 |
| 公开信息 | 策略满足、未撤销、profile/版本合规、审计承诺；不公开低熵资源/目的原值 | P8 §1.1；P9 §3.2 |
| 隐藏信息 | 主体、委托关系、资源/目的 scope、策略参数、原始 cap/history | P8 §1.1；P9 §3.2 |
| 陌生验证 | **PARTIAL**：外部审阅者可验证关系，但资源权利仍由 owner 独立决定 | P9 §3.2 necessary never sufficient |
| 在线撤销 | **YES**：撤销链与状态根新鲜性必须实时检查 | P1 §3.6；P8 §7；P9 §1 |
| 执行端可信 | **PARTIAL / REQUIRES_MORE_EVIDENCE**：backend 必须独立观察执行；ZKM 明确不是 delivery evidence | P9 §4.4/§4.6 |
| ZKP 增益是否值得成本 | **PARTIAL / CONDITIONAL**：若监管方要求陌生人可验证隐藏谓词则有增益；成本无实证，ZKM-NF 尚未激活 | `I`，基于 P8/P9 |

### 最佳位置

**方案 C（混合，条件性）**：运行时能力监控执行与撤销；ZKM-NF/DAC 提供隐藏关系证明；内容治理覆盖 observable sink；backend 提供资源权利与执行证据。

### 失败模式

- 如果各部分只是“各验各的”，就是拼接，不能得到单一联合安全陈述。
- 若合法 sink 外部可见，能力监控无法阻止内容泄露（P1 Proposition 1）。
- 若把 authority consumption 说成 effect exactly-once，则违反 P9 §4.4。

---

## S4 — 高频工具调用

### 场景样例

Agent 在长流程中频繁调用内部工具：搜索、读取、格式化、投递到内部队列；每次调用都需要低延迟 fail-closed 授权。

### 逐项需求

| 问题 | 判定 | 依据 |
|---|---|---|
| 主要威胁 | confused deputy、参数污染、预算超额、陈旧 token | P2 §3.1；P1 §3.4–3.6 |
| 信任组件 | policy engine、gateway、capability table、connector labels | P1 §4.1；P2 §3 |
| 公开信息 | token claims、调用参数、决策原因 | P2 §3.1；P1 §4.1 |
| 隐藏信息 | 通常无需隐藏关系；敏感参数可按 label 控制 | `I` |
| 陌生验证 | **NO** | `I` |
| 在线撤销 | **YES**：撤销需快速反映到 capability table | P1 §3.6；P2 §3.1 |
| 执行端可信 | **PARTIAL**：网关可阻断调用，但仍需处理回执真实性 | P1 §4.2；P12 |
| ZKP 增益是否值得成本 | **NO**：1–2 μs 的运行时集合检查已有直接证据；ZKP 成本无可比数据且不是需求 | P1 §5.8；`I` |

### 最佳位置

**方案 A**：DelegateGuard/AgentCap。若需要预算守恒，优先在网关维护可消费状态；不要把每调用 ZK proof 当作默认答案。

### 失败模式

- 1–2 μs 不是端到端开销；不能据此声称整个工作流只有微秒级成本。
- AgentCap 的 `b'≤b` 是上限约束，仍需可信网关维护剩余预算。

---

## S5 — 高影响操作

### 场景样例

资金划转、权限变更、生产环境部署或对外发布。操作不可逆或影响大，且有外部审计方。

### 逐项需求

| 问题 | 判定 | 依据 |
|---|---|---|
| 主要威胁 | 执行漂移、双花/重复执行、陈旧权限、合法密钥签虚假回执、holder 绕过 mandate | P8 §1.3；P9 §4.4；P12 |
| 信任组件 | 执行后端/结算层、审批人、TEE/RA 或可信观察点、撤销状态源 | P11；P8 §1.3 |
| 公开信息 | 操作承诺、状态根、未撤销证明、审批结论；细节按披露策略 | P8 §5；P9 §3.2 |
| 隐藏信息 | 可能需要隐藏 principal、策略参数、历史；但高影响操作常需可追责 | P8 §1.1；P9 §7 disclosure rules |
| 陌生验证 | **YES / PARTIAL**：外部审计者要验证授权与状态，但执行事实仍依赖后端或日志 | P8 §1.1；P11 |
| 在线撤销 | **YES**：撤销、epoch、max-staleness 必须执行时检查 | P8 §7；P11c |
| 执行端可信 | **YES（硬需求）**：关系层证明不足；必须有 backend/TEE/ledger 证据 | P9 §4.4；P10 Eq.(8)；P12 |
| ZKP 增益是否值得成本 | **PARTIAL**：对 authority conservation 和隐藏策略有增益；对真实 effect 无增益；成本 `UNKNOWN` | P8 §4.3；P9 §4.4 |

### 最佳位置

**方案 C，但只是条件候选**：ZKM 类证明负责 authority consumption；DelegateGuard/AgentCap 负责调用点；TEE/backend/ledger 负责执行证据；显式人工审批或 declassification 负责高影响语义。

### 失败模式

- ZKM 的 holder 可不经 mandate 移动托管价值（P8 §1.3）。
- exactly-once 只针对 authority consumption，不针对 effect（P9 §4.4）。
- 有效回执不是执行证据（P11、P12）。

---

## 场景对照总表

| 场景 | 主要需求 | 最佳当前位置 | ZKP 增益 | 关键缺口 |
|---|---|---|---|---|
| S1 企业内部 | 执行点强制、撤销、低摩擦 | A：DelegateGuard / AgentCap | NO/LOW | adapter 与 mediation boundary |
| S2 跨组织 | 隐藏链/身份、陌生验证 | B：DAC / ZKM | YES（关系层） | 外部主体真实性、撤销新鲜性 |
| S3 高合规 | 隐藏策略、审计、内容治理 | C（条件） | PARTIAL | ZKM-NF reserved、backend 执行 |
| S4 高频调用 | 低延迟、fail-closed、预算 | A | NO | 端到端成本未测 |
| S5 高影响 | 执行真实性、守恒、可追责 | C（条件） | PARTIAL | effect exactly-once 不可由 ZKM 保证 |
