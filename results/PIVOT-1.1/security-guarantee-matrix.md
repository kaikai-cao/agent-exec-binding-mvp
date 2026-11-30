# PIVOT-1.1 — 统一安全保证矩阵

**要求**：维度覆盖安全保证、隐私、授权语义、状态管理、执行可信、验证模式、性能、部署成本、扩展能力、成熟度；格子使用 `YES / PARTIAL / NO / UNKNOWN`，并附证据等级与来源定位。  
**来源编号**：`primary-source-index.md` P1–P13。  
**证据等级**：`F`=FULL TEXT；`A`=ABSTRACT；`M`=IMPLEMENTATION；`I`=基于一手架构的推论；`U`=材料不足。  
**读法**：`YES(F/P1 §3.5)` 表示一手全文支持该格；`NO(F/P1 §5.6)` 表示一手来源明确否定或该来源范围内不成立；`UNKNOWN(U)` 不写成“论文没有”。

---

## 1. 主矩阵

| 维度（按“是否存在该性质/证据”读） | DelegateGuard | AgentCap | Macaroons/SPKI/OCAP | DAC | ZKM base | ZKM-NF | CVA | AER-1/Sentinel/VET |
|---|---|---|---|---|---|---|---|---|
| **安全保证：trace-level 授权边界** | **YES(F/P1 §3.7)**：每个已执行 data-moving event 有活跃、逐跳衰减链 | **YES(F/P2 §3)**：只有有效 capability 才到工具 | **PARTIAL(F/P3 §III-A; P4 §2; P5 §6.3)**：各自有凭证/对象/链规则，非统一 trace invariant | **PARTIAL(F/P6 §3.1)**：链不可伪造，但不覆盖当前动作 | **PARTIAL(F/P8 §4.3)**：authority conservation，不覆盖外部 effect | **PARTIAL(F/P9 §1)**：in-circuit authorization + owner/backend 分权 | **PARTIAL(F/P10 §1/§5.2)**：请求绑定关系定义，PoC 部分实现 | **NO(F/P11 §13.1; P12)**：记录/回执不证明副作用 |
| **隐私：隐藏主体/委托图/属性** | **NO(F/P1 §4.3)**：运行时授权，不为陌生验证隐藏 | **NO(F/P2 §3.1)**：token claims 可见于 verifier/gateway | **PARTIAL(F/P3 §III-C)**：第三方 caveat 可隐藏特定断言 | **YES(F/P6 §3.1)**：身份与链匿名不可链接 | **YES(F/P8 §1.1/§4.6)**：principal/cap/history 隐藏；observer 仍有 residual | **YES(F/P9 §3.2)**：resource/purpose 低熵字段强制 blinding | **YES(F/P10 §1)**：private attributes in witness | **NO(F/P11)**：日志/回执关注完整性，不隐藏主体 |
| **授权语义：holder/purpose/op/sink/depth 衰减** | **YES(F/P1 Eq.(3)(4))**：五维显式且父 active | **YES(F/P2 §3.1)**：action/resource 相等，budget/TTL/depth 衰减 | **YES(F/P3 §III-A; P4 §2; P5 §6.3)**：caveat/包装/授权交集 | **PARTIAL(F/P6 §3)**：level-L 与可委托性，非通用语义偏序 | **YES(F/P8 §4.3/§5)**：DELEGATE/SPLIT/ROTATE 状态转换 | **YES(F/P9 §3.1 `att-01`–`att-10`)**：profile/binding/scope/depth/unit 约束 | **PARTIAL(F/P10 §5.2)**：请求/策略绑定，delegation orthogonal | **NO(F/P11d)**：SentinelAgent 是结构保持，VET 不支持层级 |
| **状态管理：撤销、新鲜度、预算守恒** | **YES(F/P1 §3.6)**：subtree revocation；**PARTIAL** 预算 | **YES(F/P2 §3.1)**：revocation/remaining budget 在网关；上限非守恒 | **PARTIAL(F/P3 §III-A; P5 §5)**：caveat/CRL/revalidation，无统一预算 | **NO(F/P6)**：无 consumable-state；近邻摘要有撤销 | **YES(F/P8 §4.3/§7)**：nullifier + cap conservation + principal-only revocation | **YES(F/P9 §3.1/§4.3, SPECIFIED)**：单位守恒、owner-local challenge；仍未激活 | **PARTIAL(F/P10 §5.2)**：nonce + 外部网关 stateful replay，实现细节未给 | **PARTIAL(F/P11a/b/c)**：日志完整性/RA freshness，不等于应用状态守恒 |
| **执行可信：真实外部 effect** | **PARTIAL(F/P1 §4.2/§6)**：只调解被路由事件 | **PARTIAL(F/P2 §3)**：工具边界放行，不等于副作用真实 | **NO(F/P3/P4/P5)**：服务方/对象规则，无外部执行证明 | **NO(F/P6)**：凭证验证不执行动作 | **PARTIAL(F/P8 §1.3)**：支付场景授权证据；holder 可绕过 | **NO(F/P9 §3.2/§4.4)**：proof necessary never sufficient；不是 delivery evidence | **NO(F/P10 §4.5/Table 2)**：runtime execution binding Open | **PARTIAL(F/P11)**：TEE/RA/backend 观察可增强，但各自有信任根 |
| **验证模式：陌生验证者可直接验证** | **NO(F/P1 §4.1)**：依赖本地 monitor 与审计日志 | **NO(F/P2 §2)**：依赖可信 policy engine/gateway | **PARTIAL(F/P3 §III-A)**：目标服务，不是任意陌生人 | **YES(F/P6 §3)**：CredVerify 面向陌生验证者 | **YES(F/P8 §1.1)**：stranger verifiability | **YES(F/P9 §3.2, SPECIFIED)**：profile 证明可外部验证，但需 owner 独立接受 | **YES(F/P10 §1)**：VerifyAuth 关系可外部验证 | **PARTIAL(F/P11b)**：SCITT receipt 可离线验证，但依赖 issuer key |
| **性能：有可定位测量证据** | **PARTIAL(F/P1 §5.8)**：1–2 μs per-decision；不是端到端 | **PARTIAL(F/P2 Abstract)**：ASR/任务实验；无本轮可直接比较的延迟数字 | **UNKNOWN(F/P3/P5)**：有原型评测但无本场景可比数据 | **UNKNOWN(F/P6)**：证明复杂度 O(Lk)，无本场景 benchmark | **UNKNOWN(U/P8)**：规范无 proof 性能数字 | **UNKNOWN(U/P9)**：快照无性能数据 | **NO(F/P10 §7)**：PoC 无 benchmark | **PARTIAL(F/P11d)**：SentinelAgent/VET 有各自实验，但不可直接换算 |
| **低部署成本证据** | **PARTIAL(I/P1 §4.1–4.3)**：wrapping 现有框架，但须全表面调解 + egress policy | **PARTIAL(I/P2 §3)**：MCP wrapper/gateway 明确，策略配置需审计 | **PARTIAL(I/P3/P5)**：成熟凭证但需服务/CA 集成 | **UNKNOWN(U/P6/P7)**：无本阶段可比部署成本 | **UNKNOWN(U/P8 §5)**：target adoption 是独立 gate | **NO(F/P9 §1)**：profiles reserved，不能部署 | **UNKNOWN(U/P10)**：PoC 无部署成本 | **PARTIAL(I/P11)**：日志/TEE 可接入，但信任根与运维成本未量化 |
| **扩展能力：多表面或多 effect** | **PARTIAL(F/P1 §4.2)**：四类表面；固定五维谓词 | **PARTIAL(F/P2 §3)**：MCP 工具边界；策略语言可扩展 | **PARTIAL(F/P3/P5)**：caveat/证书可表达多条件，语义需应用定义 | **PARTIAL(F/P6/P7)**：属性委托扩展存在，执行不覆盖 | **NO(F/P8 §1.3)**：base 只定义 value transfer | **YES(F/P9 §4, SPECIFIED)**：quota/permission/action 三类框架，但 reserved | **PARTIAL(F/P10 §1)**：关系可扩展，PoC 不全 | **PARTIAL(F/P11)**：回执/TEE 可组合，非统一语义 |
| **成熟度：部署且 benchmarked** | **NO(F/P1 §6)**：原型/workflow benchmark；“部署”证据未给 | **NO(F/P2)**：workshop non-archival，无生产部署 | **YES(M/P3)**：NDSS 系统 + 长期标准/实践；但不等同 Agent 部署 | **PARTIAL(F/P6; A/P7)**：正式构造，未给本场景部署 | **NO(F/P8 §5)**：reference implementation，不是 adoption；无性能 | **NO(F/P9 §1)**：reserved | **NO(F/P10 §5.2/§7)**：hypothesis + PoC | **PARTIAL(F/P11)**：RFC/草案与原型并存，非统一方案 |

---

## 2. 关键空格解释

1. **执行可信列全列没有 YES**：这是本阶段最重要的比较结果。DelegateGuard 的中介边界、ZKM 的支付授权、SentinelAgent 的 DAS 依赖、SCITT 的日志包含性都不是“外部 effect 必然发生”的证明。
2. **隐私列中 DelegateGuard/AgentCap 的 NO 不是缺点**：它们面向同信任域执行点；隐私不是目标。把 NO 机械理解为“差”会导致错误选型。
3. **ZKM-NF 的多项 YES 都带 `SPECIFIED`**：不能因为规范写出不变量就写成 DEPLOYED/BENCHMARKED。
4. **性能列大量 UNKNOWN 是证据诚实**，不是“性能差”。本阶段没有新实验，不能补数字。
5. **低成本部署证据不等于低成本事实**：矩阵只记录证据；架构推断标 `I`，不能当论文实测。

---

## 3. 场景到矩阵的行选择

| 场景 | 必须满足的行 | 可以放宽的行 | 推荐组合 |
|---|---|---|---|
| S1 | trace 授权、状态管理、低部署成本 | 隐私、陌生验证、ZKP 性能 | DelegateGuard / AgentCap |
| S2 | 隐私、陌生验证、链不可伪造 | 本地低延迟、强执行证据 | DAC + ZKM 关系层 |
| S3 | 隐私、授权语义、状态管理、审计 | 端到端 proof 性能（未知） | DelegateGuard + ZKM-NF + 内容治理 |
| S4 | trace 授权、性能、低部署成本 | 隐私、陌生验证 | DelegateGuard / AgentCap |
| S5 | 执行可信、状态管理、陌生/审计验证 | 低部署成本 | ZKM authority + monitor + backend/TEE 证据 |
