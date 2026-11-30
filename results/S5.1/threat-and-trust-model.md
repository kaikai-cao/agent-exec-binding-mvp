# S5.1 — 威胁与信任模型

**阶段**：S5.1 高影响 Agent 权限变更联合信任审查  
**对象**：\(\Delta=\operatorname{Grant}(p,r,o,t_{\mathrm{exp}})\)  
**证据等级**：场景定义与相关工作边界为 `INFERRED`；文献事实按各节标注。

---

## 1. 信任根清单

| 编号 | 信任根 | A 依赖 | B 依赖 | C 依赖 | 能否被 ZKP 消除 | 证据 |
|---|---|---|---|---|---|---|
| T1 | 管理员/root policy 的真实性 | YES | YES | YES | NO | `INFERRED`；ZKM base 也明确 base issuance self-issued 不证明 principal 外部真实性（`FULL TEXT`） |
| T2 | 审批者身份与审批链配置 | YES | PARTIAL | YES | NO | ADR-0030 §5 identity/transport（`FULL TEXT`） |
| T3 | 执行网关/PEP 的完整调解 | YES | NO | YES | NO | DelegateGuard §6 mediation boundary（`FULL TEXT`） |
| T4 | 策略版本、链版本、撤销状态新鲜度 | YES | PARTIAL | YES | NO | ADR-0030 §6（`FULL TEXT` + `IMPLEMENTATION`）；ZKM-NF §3.2（`FULL TEXT`） |
| T5 | 生产 IAM/权限控制面真实状态 | PARTIAL | PARTIAL | YES | NO | RFC 9943 §9.2 明确注册声明不证明陈述为真（`FULL TEXT`） |
| T6 | 日志/Receipt 签发者身份与日志一致性 | PARTIAL | PARTIAL | PARTIAL | NO | RFC 9943 §7.1、§5.1.3（`FULL TEXT`） |
| T7 | 证明系统 trusted setup / VK / 实现正确性 | NO | YES | YES | 只能迁移，不能消除 | CVA/ZKM 均有此问题；本阶段 `UNKNOWN` 成本 |
| T8 | 低熵字段 blinding 与承诺域分离 | NO | YES | YES | 可通过设计缓解 | ZKM-NF `fc-08`（`FULL TEXT`） |
| T9 | 外部审计者接收的视图完整性 | YES | PARTIAL | PARTIAL | PARTIAL | `INFERRED` |

**核心结论**：ZKP 能减少审计者对 \(p,r,o\) 明文的依赖，但不能消除 T1/T2/T3/T5/T6 这些外部信任根。

---

## 2. 对手能力

### 2.1 Agent / 被污染任务输入

对手可以：

- 诱导 Agent 发起不在 root policy 内的 \(\Delta\)；
- 修改请求参数，使审批时看到的参数与执行时不同；
- 在审批后重用旧 action digest；
- 在策略版本改变后继续执行；
- 利用 prompt/tool output/shared memory 注入影响 Agent 提议。

对手不能直接：

- 伪造管理员 root policy 签名；
- 伪造审批服务密钥；
- 修改生产 IAM 数据库；
- 伪造审计者信任的日志 Receipt。

证据等级：`INFERRED`；AgentCap §2、DelegateGuard §2.2 提供相近威胁模型（`FULL TEXT`）。

### 2.2 恶意或错误工具适配器

对手可以：

- 向审计系统返回自洽但虚假的“已执行”回执；
- 实际执行一个动作，声称另一个动作；
- 在合法密钥指导下签发虚假声明。

本场景不能直接假设适配器可信，否则 E 层论证退化。B.1.1 E2.2 的原始实验给出直接反例：100/100 合法密钥签出自洽虚假回执，网关 `ALLOW_EXECUTED`，PR=DR=0、UER=1.0（`IMPLEMENTATION`）。

### 2.3 审计者视角

外部审计者：

- 不应默认知道完整 \(p,r,o\)；
- 可看到有限的授权关系、状态承诺、版本一致性、执行生效证据；
- 不应默认信任网关给出的未绑定审计视图；
- 可独立验证签名、承诺、proof、日志 Receipt。

---

## 3. 八类失败场景的信任含义

| 场景 | 根因 | 主要信任根 | A 能否处理 | B 能否处理 | C 需要什么 |
|---|---|---|---|---|---|
| 重放 | 同一审批/token 重复使用 | T2/T4 | ADR-0030 consume；Txn-Token 需 workload 记录 `txn` | 承诺/nonce 可防证明重放 | 共享 nonce + 一次性消费 |
| 并发 | 两个 Agent 基于同一旧策略版本授权 | T3/T4 | ADR-0030 设计上要求原子 consume；测试未覆盖真正并发 | ZKP 本身不提供状态串行化 | 服务端原子状态转换 |
| TOCTOU | 审批后、执行前策略变化 | T4 | ADR-0030 执行前重校 action/policy/chain digest | 证明绑定当前版本才有帮助 | 执行时重新检查共同承诺 |
| 撤销 | 委托或审批撤销后旧证明仍被接受 | T4 | 需执行时读取撤销状态 | 需撤销根绑定 proof | 共同 revocation_root |
| 回滚 | 生产恢复旧策略状态 | T5 | 网关日志可发现，但依赖可信日志 | 状态根可绑定，但根来源仍外部 | append-only 外部状态观察 |
| 分叉 | 两个执行节点报告不同有效状态 | T5/T6 | 需一致性与 quorum/日志审计 | ZKP 不消除状态分叉 | 透明日志或共识观察 |
| 故障恢复 | 变更提交但响应丢失 | T5 | 需幂等键与状态查询 | proof 不说明 effect | 幂等边界 + 状态观察 |
| 虚假回执 | 后端合法签名但状态未更新 | T5 | 不能仅信回执 | 不能仅信回执 | 独立状态读取/约束密钥 |

证据等级：`INFERRED`；其中 ADR-0030 执行前重校与一次性消费为 `FULL TEXT + IMPLEMENTATION`，OAuth Transaction Tokens 的 replay 边界为 `FULL TEXT`，SCITT 的声明真实性边界为 `FULL TEXT`。

---

## 4. 信任边界图

```text
管理员 / root policy
        │
        ▼
委托/策略/审批服务 ── policy_v, chain_v, revocation_root
        │
        ▼
Agent ──Delta──> 执行网关 / PEP ──> 生产 IAM 控制面
        │                │                 │
        │                │                 └── 状态观察点（必须有）
        │                └── action_digest / consume
        └── proof / audit view（可选）

外部审计者：
  可验证：签名、承诺、proof、日志包含性、状态根一致性
  不可自动验证：root policy 现实正确性、未经观察的生产副作用、审计视图未绑定部分
```

---

## 5. 不声称的安全性质

本阶段不声称：

- 形式化 soundness / ZK / 匿名性已经实现；
- ADR-0030 已经解决生产状态一致性；
- AIMS-01 是正式标准；
- OAuth Transaction Tokens 天然抗重放；
- SCITT Receipt 证明声明为真；
- ZKM 非金融 profile 已部署；
- C 方案已经不是拼接；
- ZKP 在本场景有已测得的性能优势。

---

## 6. 模型结论

1. **A 的强项**：在可信网关和持久化审批服务内，强绑定 action/policy/chain version，并提供 fail-closed 执行前重校。
2. **A 的边界**：不能让不信任网关的外部审计者看到隐藏 \(p,r,o\) 后的独立证明；不能仅靠后端成功响应证明生产状态真实生效。
3. **B 的强项**：可隐藏 \(p,r,o\) 并证明授权关系/状态关系。
4. **B 的边界**：不能替代状态新鲜度和执行观察点；成本未测。
5. **C 的必要条件**：单一联合接受关系 + 共享绑定变量 + 独立执行锚；否则只是拼接。
