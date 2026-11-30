# PIVOT-1 — 隐私需求与泄露函数

**阶段**：多跳委托授权研究可行性审查  
**目标**：明确“验证者不必获知完整身份、委托关系或敏感策略属性”到底要求什么，以及现有方案是否已经达到。

---

## 1. 参与方与对手

| 角色 | 能力 | 不应获得的信息 |
|---|---|---|
| `V`：独立验证者 / 陌生验证者 | 拥有验证密钥、公开参数、当前时间、撤销根、策略注册根；可验证 proof | 真实 `P_0..P_n`，完整委托图，私密属性，实际 cap/余额/历史 |
| `I_i`：委托链中的中间 Agent | 知道自己的父/子交互上下文，可能恶意 | 不应凭证明获得与自己无关的真名或隐藏属性 |
| `B`：资源 owner / backend | 执行 effect，必须做访问决策 | 不必获得完整委托图；但必须获得足以独立确认 issuance 合法性的信息 |
| `A`：恶意持有者 | 可重放、拆分、伪造左右声明、探测低熵字段 | 不应扩张权限或链接不同展示 |

这里区分两类“隐私”：

- **对陌生验证者隐藏**：ZKM 的 principal-hidden / stranger-verifiability。
- **对资源 owner 隐藏**：只有当 owner 愿意接受“proof necessary not sufficient”并另有 issuance 合法性输入时才成立；ZKM 非金融框架明确把这项责任交给 backend。

---

## 2. 信息泄露函数

公开输入建议限定为：

```text
public =
  vk / statement_set_id
  profile_set_id
  root_id 或 root_registry_commitment
  Com(D_n)
  action_commitment / resource_scope commitment / purpose_scope commitment
  ctx_hash
  current_time 或 epoch
  revocation_root
  policy_registry_root
  nullifier
  必要的 transition kind / successor arity
```

应隐藏的 witness：

```text
private =
  P_0..P_n 的真实身份与可链接 pseudonym
  δ_1..δ_n 的完整边关系
  R_i / O_i 的明文集合
  B_i 的原始值、剩余值与历史消费
  policy attributes / purpose scope 的明文
  session/tenant 内部细节（除必要承诺外）
```

必要公开不可避免项：

- 验证者必须知道它验证的是哪个 statement/VK/profile，否则无法判断语义。
- backend 必须知道足够信息决定是否放行资源访问；ZKM 非金融框架明确说证明对访问是必要而非充分。
- 撤销与 freshness 至少需要公开 epoch、根或等价状态。
- 可追究性若要求事后追责，需要条件披露或 escrow；完全匿名与可追责存在张力。

---

## 3. 六个隐私性质

### P1 主体身份隐藏

对不同委托链展示，验证者不能确定 `P_i` 是否相同。

- DAC（BCCKLS 2009）给出正式 anonymity 定义：pseudonyms、credentials、proofs 与用户身份和委托链无关；对手甚至不能识别自己委托过的凭证。
- ZKM 基础规范把 principal-hidden 作为 design goal。

### P2 展示不可链接

同一凭证的两次展示不能链接。

- DAC 通过 rerandomization 达到不可链接。
- ZKM 通过隐藏 principal/cap/history 与 nullifier 设计避免泄露历史；但 nullifier 的跨展示语义需按应用设计，不能默认“无链接”。

### P3 委托图隐藏

验证者不应知道 A→B→C 的具体边，只应知道“存在一条满足逐跳约束、锚定到 root 的链”。

- DAC 的 `CredVerify` 只验证 level-L 与 root，不公开链中身份。
- ZKM §1.1 明确把 hidden delegation graph 作为与 attenuated-capability 家族的差异。

### P4 属性/策略谓词隐藏

验证者只学习谓词为真，不学习底层属性。

- CVA 明确支持 selectively preserving confidentiality of private authorization attributes。
- NiyamAI 证明策略分类满足但不公开完整策略文本。
- ZKM 隐藏 policy parameters 与 remaining cap。

### P5 预算/历史隐藏

验证者不应学习原始 cap、剩余 cap 或历史消费。

- ZKM 把这作为核心目标，并区分 public disclosure 与 private committed state。
- 普通 AgentCap/Macaroons 不具备该性质。

### P6 条件可追责 / 可撤销

完全匿名会削弱责任归属。可行折中：

- 身份 escrow 或条件披露；
- 匿名撤销，如 DAAC-CR 摘要声称的 chainable revocation；
- 对 root/subtree 撤销而不暴露具体节点身份。

**证据限制**：DAAC-CR 最终 TIFS 全文未取得，本阶段只按 `ABSTRACT` 处理，不单独作为强结论依据。

---

## 4. 低熵字段必须隐藏承诺

ZKM 非金融框架指出：`resource_scope` 与 `purpose_scope` 是低熵字段，可能是路径、endpoint name、model id 或短词表值；普通哈希承诺可被字典攻击，且因为跨后继保持而成为稳定的 lineage correlator。因此要求 fresh scope blinding，禁止 blinding reuse。

本阶段据此得到硬约束：

```text
Com(Q) / Com(resource) / Com(purpose) 必须是 hiding commitment，
不能是未加随机盲因子的确定性哈希。
```

这也修正了任何“用 SHA-256 承诺隐藏资源/策略即可”的说法。

---

## 5. 对验证者不可公开什么

为了保持上述隐私，验证者不应看到：

- 明文委托链 `A, B, C` 及其关系；
- 各跳完整 `R_i, O_i, B_i, T_i, V_i`；
- 凭证之间可关联的稳定标识；
- 低熵资源/策略字段的确定性承诺；
- 失败尝试泄露的成员关系或属性信息。

可以公开：

- proof、statement id、profile id、VK 或 VK digest；
- 承诺值、nullifier、撤销根、epoch；
- action/resource/purpose 的隐藏承诺；
- “valid / within cap / unrevoked / unexpired / policy satisfied” 等结论位。

---

## 6. 隐私与执行信任的冲突

**关键边界**：ZKM 非金融框架明确要求 backend 把验证通过的 mandate proof 视为 necessary and never sufficient，并独立确认 principal 是否真有资源权限。

这意味着：

- 若验证者同时是资源 owner，它必须获得足够信息做访问决策；完全隐藏不现实。
- 若验证者只是陌生人，它可验证隐藏关系，却不能替资源 owner 做合法性决定。
- ZK 能隐藏关系并证明谓词，不能凭空建立“principal 真有该资源权限”的外部事实。

因此，“隐藏完整身份/关系/属性 + 独立验证 + 实际执行绑定”三层不能简单合为一个 ZK 命题；前两层可由 DAC/ZKM 覆盖，第三层依赖 backend/TEE 信任根。

---

## 7. 判断

| 隐私目标 | 现有覆盖 |
|---|---|
| 主体身份隐藏 | DAC 全文、ZKM 全文 |
| 展示不可链接 | DAC 全文、ZKM 全文（按 nullifier 语义限定） |
| 委托图隐藏 | DAC 全文、ZKM 全文 |
| 属性/策略谓词隐藏 | CVA 全文、ZKM 全文、NiyamAI 全文 |
| 预算/历史隐藏 | ZKM 全文 |
| 低熵字段隐藏承诺 | ZKM 非金融框架全文 |
| 条件可追责 | DAAC-CR 摘要、传统匿名凭证文献；本阶段证据不足但不作为唯一依据 |

结论：任务包中的隐私目标不是一个尚未解决的新密码学问题；最接近工作已经给出明确威胁模型、正式安全定义或规范级设计。
