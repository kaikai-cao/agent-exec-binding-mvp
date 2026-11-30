# PIVOT-1.1 — ZKM / ZKM-NF / CVA 成熟度与边界

**证据**：ZKM base（P8，`FULL TEXT`）、ZKM Non-Financial Profiles（P9，`FULL TEXT`）、CVA（P10，`FULL TEXT`）  
**要求**：必须区分 `SPECIFIED / IMPLEMENTED / DEPLOYED / BENCHMARKED`，不得把论文设计、参考实现、公开代码与真实部署混为一谈。

---

## 1. 成熟度总表

| 系统 | SPECIFIED | IMPLEMENTED | DEPLOYED | BENCHMARKED | 证据定位 |
|---|---|---|---|---|---|
| **CVA** | **YES**：形式化关系 `R_CVA(x,w)`，Eq.(4)–(7)；Eq.(8) 三类证据分离 | **PARTIAL**：Groth16/Circom/snarkjs/bn128 PoC 只实例化选定元素；context binding Open；runtime execution binding Open | **UNKNOWN / NO**：论文定位为 hypothesis + PoC，未给生产部署 | **NO**：本阶段与 B.1 核查均未发现 proof/系统性能基准 | P10 §1、§5.2、§7、Table 2 |
| **ZKM base** | **YES**：v0.1.0-draft，Noir/UltraHonk(BN254)，§1.1 design goals、§4.3 invariant、§5 statements | **PARTIAL**：`noir/zkm_issuance`、`noir/zkm_mandate_transition`、`noir/zkm_spend_conjoined` 等参考实现；not-yet-enforced list 空 | **UNKNOWN / NO**：规范称 target deployment adoption 是 independent gate；未给公开真实部署证据 | **UNKNOWN / NO**：文本未给 proving time、verification time、proof size、gas 或吞吐数字 | P8 顶部元数据、§5 |
| **ZKM Non-Financial Profiles** | **YES**：v0.1.0-draft，pinned mechanics + conformance vectors；§3.1 `att-01`–`att-10` | **UNKNOWN**：公开快照明确 registry/checker/vectors 在快照外；不能从 prose 推断完整实现 | **NO**：所有非金融 profile 仍 `reserved`，cannot be activated from this snapshot | **UNKNOWN**：公开快照无性能数据 | P9 §1、§4.2–4.5、§8 |

**结论**：CVA 和 ZKM 都不是“已经部署并 benchmark 的万能授权系统”。它们的价值在于关系定义、状态语义和隐藏性设计。

---

## 2. ZKM base 的关键边界

### 2.1 能证明什么

§1.1 的 design goals：

```text
verifier learns only:
  valid mandate · unrevoked · within remaining cap · unexpired · policy satisfied

never learns:
  principal identity · original cap · prior spend history
```

并明确：

- stranger verifiability；
- conservation of authority；
- principal-only revocation，revocation kills entire delegation subtree。

§4.3 的不变量：

```text
Σ remaining_cap(successors) + spent_amount + retired_amount
  = remaining_cap(input)
```

### 2.2 不能证明什么

- **base issuance self-issued**：只证明知道 issuance material；不证明外部主体授权；agent may be its own principal。
- **credential-bound issuance 有条件**：若要 credentialed principal，需 `zkm:issuance-zkc:v1`，且目标 registry 全历史禁用 base `zkm:issuance:v1`；proof 不揭示初始 statement 类型。
- **custody 绕过**：§1.3 明确 holder 可以不提交 mandate，通过普通有效 ZKA transfer 移动全部托管价值；cap/expiry/policy/revocation 只约束携带 ZKM 证据的支付，不提供 custody loss limit。
- **effect 限定**：只定义 `zkm:effect:value-transfer:v1`；禁止通过字段重解释获得非金融 effect。
- **observer residual**：asset_id、settlement context、时间接近性、transition kind、successor arity 可见；活动是 unattributable，不是 invisible。

### 2.3 成熟度判读

参考实现存在，但目标部署采用是 separate gate；规范文本没有性能数字。因此成熟度为 `SPECIFIED=YES / IMPLEMENTED=PARTIAL / DEPLOYED=UNKNOWN / BENCHMARKED=UNKNOWN`。

---

## 3. ZKM Non-Financial Profiles 的关键边界

### 3.1 “specified” 的精确定义

§1 原文：

> Filing or merging them authorizes no implementation and no deployment. Every non-financial profile is still `reserved`… None is usable until a later revision activates it under the discipline of §8.

因此：

- 不能把 `resource-quota`、`resource-permission`、`resource-action` 写成已部署；
- 可以写它们已有 pinned meaning、mechanics 与 conformance vectors；
- `reserved` 是当前激活状态，不是设计缺失。

### 3.2 所有权边界

| 层 | 拥有什么 |
|---|---|
| ZKM | effect-profile type system；artifact binding；in-circuit authorization；quota conservation；monotone attenuation；depth；revocation；negotiation acceptance set 内容；fail-closed rules。 |
| Resource owner / backend | access enforcement；effect performance；accepted exercise 的 assurance；失败恢复。 |

§3.2：

> A resource owner or backend MUST treat a verifying mandate proof as necessary and never sufficient for access, and MUST independently establish that the mandate's principal held the authority being claimed.

### 3.3 衰减不变量

`att-01`–`att-10` 禁止：

- profile switch；
- artifact binding switch；
- lineage break；
- depth regression；
- duration extension；
- resource/purpose widening；
- conserved-class unit increase；
- blinding reuse。

§3.2 `fc-08`：`resource_scope` 与 `purpose_scope` 是低熵字段，必须 blinding，且 blinding term 非零。

### 3.4 non-goals 与 exactly-once

- 无 arbitrary-effect exactly-once；
- 无 universal capability registry；
- 无 public delegation lineage；
- 无 ZKA custody/exit revocation。

§4.4 说得很明确：ZKM serializes authority consumption, not effects。backend 可能执行 0 次、2 次、一次但丢记录；ZKM public input 无法区分。§4.6 `ba-04` 进一步说 authorization/reservation/consumption/dispatch 证据不是 delivery evidence。

---

## 4. CVA 成熟度与边界

CVA 的正确定位：

1. **问题定义贡献强**：Eq.(8) 把 identity/authorization/execution evidence 分开；Eq.(3) 明确 delegate 不蕴含具体请求授权；§4.5 明确 VerifyAuth=1 不蕴含 `q_exec=q_auth`。
2. **实现是 PoC**：Groth16/Circom/snarkjs/bn128 实例化选定元素；PoC 自述不是完整验证。
3. **两个关键 Open**：
   - context binding 未完整实现；
   - runtime execution binding 开放。
4. **无 benchmark / 无部署证据**：不能给出 proof 成本或生产可用性结论。
5. **多 Agent 委托不是已解决项**：Table 1 把 Proposed CVA 的 delegation 记为 orthogonal，不是已实现的完整链验证。

---

## 5. 对场景比较的含义

| 场景 | 技术位置 | 原因 |
|---|---|---|
| S2 跨组织协作 | ZKM base / DAC 的关系层；ZKM-NF 是规范方向 | 隐藏 principal/cap/history，陌生验证；但 base self-issued 与外部主体真实性仍需 credential-bound 或外部 issuer。 |
| S3 高合规工作流 | ZKM-NF 最接近，但只能作条件候选 | 资源/目的 scope 隐藏、单调衰减、撤销都在规范中；非金融 profile reserved，backend 必须独立判断资源权利。 |
| S5 高影响操作 | ZKM 仅覆盖 authority consumption | exactly-once 不覆盖 effect；必须加 backend/TEE/审批证据。 |
| S1/S4 | 通常不需要这些密码学机制 | 同信任域内运行时 monitor 更直接；ZKP 增益不足以支付复杂成本。 |

**最终判读**：ZKM/ZKM-NF 是隐私优先路线的规范级边界，CVA 是问题定义级基线；它们共同说明“隐藏关系与预算守恒”已有强设计，但都不自动解决真实执行与策略真实性。
