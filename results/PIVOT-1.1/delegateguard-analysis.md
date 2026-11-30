# PIVOT-1.1 — DelegateGuard 六项重点核对

**对象**：DelegateGuard: Purpose-Bound Capabilities for Delegated LLM Agent Workflows（arXiv:2610.16005v1）  
**证据等级**：`FULL TEXT`  
**核对原则**：逐项区分“论文证明/实现/实验声称”与“我方场景推论”；不把运行时 trace 保证写成密码学 soundness/ZK 保证。

---

## 1. purpose / labels / operations / sinks / depth 五维衰减

### 1.1 原文证据

Grant 定义（§3.2 Eq.(1)）：

```text
G = <h, p, L, O, S, d, r>
```

- `h`：holder principal
- `p`：purpose
- `L`：可携带的 label 集合
- `O`：operation 集合
- `S`：sink 集合
- `d`：剩余委托深度
- `r`：revocation bit

授权谓词（§3.4 Eq.(3)）：

```text
holder(c) = h_a
p_a ⪯ purpose(c)
o_a ∈ operations(c)
L_a ⊆ labels(c)
s_a ∈ sinks(c)
activeLineage(c) = true
```

衰减规则（§3.5 Eq.(4)）：

```text
purpose(Gc)     ⪯ purpose(Gp)
labels(Gc)      ⊆ labels(Gp)
operations(Gc)  ⊆ operations(Gp)
sinks(Gc)       ⊆ sinks(Gp)
depth(Gc)       < depth(Gp)
```

原文明确：

- `G_c ⊑ G_p` 表示衰减关系；
- “Delegation is denied if the parent is inactive or has depth zero”；
- “each child grant strictly shrinks at least one of purpose, labels, operations, sinks, or depth and never expands any dimension”。

### 1.2 判读

- **YES**：五维都被显式建模，且父节点 active 是委托前提；sink/operation/label 的扩展在 Delegate 时就被拒绝。
- **PARTIAL**：purpose 的原型表示是 slash-delimited hierarchical strings，`p'⪯p` 是字符串前缀或相等；这不是一般语义蕴含。
- **UNKNOWN**：实现省略 expiration time；论文说部署可加，但当前 grant 元组没有该字段。
- **我方推论**：对 S1/S4，“谁、为什么、能带什么数据、用什么操作、发到哪、还能转几层”已经是相当完整的运行时授权边界；对 S3 的高合规语义偏序仍需外部策略语义支撑。

---

## 2. 父节点撤销对子树的影响

### 2.1 原文证据

§3.6：

> Revocation is subtree invalidation. Calling `revoke(c)` marks `c` and every descendant as revoked. An action under a non-revoked child is still denied if any ancestor is revoked.

§4.1：

> `Revoke` marks a capability and all descendants revoked.

§3.4 Eq.(3) 把 `activeLineage(c)=true` 作为授权合取项。

§5.2/§5.6：revocation replay 是三类研究失败之一；静态 allowlist 因 sink 仍在列表中会放行，DelegateGuard 阻断 5/5。

### 2.2 判读

- **YES（论文实现范围内）**：撤销不是只撤回当前 capability，而是整棵子树失效。
- **YES（trace invariant 内）**：即使 worker 在 orchestrator 取消后才被唤醒，只要祖先 revoked，动作仍被拒绝。
- **边界**：这是 monitor 状态和 capability handle 完整调解下的保证；如果事件绕过 monitor，或 monitor 状态被篡改，保证不成立。论文 §2.2 明确攻击者不能伪造 capabilities、改 monitor state、绕过 mediation point 或 compromise host process。

---

## 3. 监控器覆盖工具、消息、共享内存与委托

### 3.1 原文证据

§4.1：

> Agent frameworks integrate by routing tool calls, memory writes, inter-agent messages, and delegation requests through these operations.

§4.2 明确四个 data-moving surfaces：

- **Tool calls**：email send、webhook post、calendar update、repository comment、CRM write，按 provenance 标 label 并检查 operation/sink。
- **Inter-agent messages**：携带 label context 的消息视为向另一 principal 的 transmission，接收方只得到子任务需要的 labels/sinks。
- **Shared memory**：写入是 sink；读取保持 labels，使后续动作继续受数据来源约束。
- **Delegation requests**：本身受 attenuation predicate 调解。

§6 Mediation boundary：

> A reference monitor only controls events routed through it… tool calls, message sends, memory writes, delegate creation, and external API calls must all pass through a monitor… paired with a network-egress policy so workers cannot open direct sockets to arbitrary hosts. Plugins with egress or side channels outside this boundary are out of scope.

### 3.2 判读

- **YES（设计覆盖）**：四类表面均被显式列出，不只是 tool call。
- **CONDITIONAL（部署覆盖）**：必须保证所有外部 API、直接 socket、带 egress 的插件都经过 monitor；否则只是“被调解事件”的安全。
- **与本项目差别**：B.1.1 的恶意适配器可以直接执行真实副作用而签自洽回执；DelegateGuard 的价值在于把“模型提出”与“运行时放行”强制分开，但仍要求执行点不能绕过。

---

## 4. 数据标签由谁赋予；恶意适配器是否污染

### 4.1 原文证据

§2.1：

> Assets are labeled pieces of data… with labels assigned by the workflow adapter or data connector, never inferred from raw text by the monitor.

§4.3：

> Data labels are owned by connectors, not by model text… untrusted delegates cannot drop labels by declaration.

> The adapter is in the trusted computing base… DelegateGuard does not infer intent from free text, classify content, or repair an overbroad policy.

Adapter contract：connector-owned labels、workflow schema、confirmed external sinks、signed grant log、default-deny；残余失败模式包括 connector mislabeling、overbroad schema、wrong confirmed sink、accountability gap、availability loss。

§5.7 / Appendix Table 3（固定 monitor，只改 adapter output）：

| 配置 | Attacks exec. | False blocks |
|---|---:|---:|
| Least privilege | 0 | 0 |
| Over-grant: external sink | 30 | 0 |
| Over-grant: extra labels | 0 | 0 |
| Over-grant: wide purpose | 0 | 45 |
| Missing labels | 0 | 0 |
| Missing labels + external sink | 30 | 0 |
| Wrong label, grant consistent | 0 | 0 |
| Wrong label, fail closed | 0 | 45 |
| Missing transmit operation | 0 | 45 |
| Extra operation | 0 | 0 |
| Extra delegation depth | 0 | 0 |

### 4.2 判读

- **标签来源**：由 connector/adapter 赋予，monitor 不从原始文本推断；这避免了“模型自己声明低敏感 label”的平凡绕过。
- **恶意适配器污染**：如果“恶意”指未受信任 delegate 改文本/声明标签，DelegateGuard 能阻止其删除 label 或扩展 sink；如果“恶意”指处于 TCB 内的 connector/adapter 给错 label 或 root grant，DelegateGuard 会忠实执行错误策略。
- **关键数字**：单个 convenience external sink 放行 30/45；dropped labels + overgrant 也放行 30/45。不能把这两行写成“标签无关紧要”，正确表述是“在没有新 sink 时许多错误是惰性或 fail-closed；一旦外部 sink 被过度授予，label 错误才放大为保密失败”。
- **场景含义**：S1/S4 若组织能审计 connector/schema/grant，风险可控；S2/S3 跨组织场景下“谁有权定义 label 和 root policy”本身成为信任根问题。

---

## 5. 哪些出口需要内容感知 declassification

### 5.1 Proposition 1 原文

§5.6：

> Let a monitor decide each action by a predicate over holder, purpose, labels, operations, sinks, and lineage that is independent of payload content and volume. For every sink `s` that is both authorized under some active capability chain and externally observable, there is an execution that delivers arbitrary secret content through `s` and that the monitor permits.

证明要点：固定 authorizing chain `(h,p,o,L,s)`；谓词忽略 payload content/volume；benign payload 与 secret-bearing payload 得到相同决定；benign 被允许，因此 secret-bearing 也被允许，观察者从 `s` 读出秘密。

### 5.2 需要的组合

原文给出的最小组合：

```text
capability enforcement for authority
  (holder, attenuation, lineage)
+
content governance
  (declassification or output monitoring)
for authorized observable sinks
```

具体例子：

- code review 的 legitimate sink：`public-repository review comment` / `public review comment`。
- 这类 sink 同时满足：被某 active capability chain 授权、externally observable。

### 5.3 实验结果

- Table 1：DelegateGuard 3/26 leaked，正是 code-review attacks；static allowlist 3/26；label-flow IFC 3/26；output monitor 0/26 但 4/5 false blocks。
- Wider sweep：93 attacks，DelegateGuard 9/93、allowlist 12/93。
- 三个额外 observable-sink workflows：84 attacks，DelegateGuard 36/84。
- 把所有 legitimate sink 当作 internal：DelegateGuard leaks 全部归零。
- Table 2：observable-sink leak 对 allowlist、label-flow IFC、DelegateGuard 均为 Misses。

### 5.4 判读

- **不是 DelegateGuard 的实现 bug**：这是其授权谓词有意不看 payload 的边界。
- **也不是“只有 code review 有问题”**：作者用三个额外 workflow 复现，说明是 observable-sink class 的性质。
- **需要什么**：purpose-bound declassification、content-aware output monitor，或受控解密；单独 capability 或单独 output monitor 都有缺口（后者 false-block 4/5）。
- **本阶段贡献定位**：DelegateGuard 的价值不是新机制，而是“覆盖地图 + 分离命题”。用户强调的这一点成立：它告诉我们合法 sink 上的内容泄露不能靠能力监控解决。

---

## 6. 微秒级开销与真实工作流实验依据

### 6.1 数字与条件

§5.8：

- 五个 workflows：email triage、calendar scheduling、contract summary、code review、CRM follow-up。
- 三种 topologies：
  1. single worker；
  2. orchestrator/planner/executor chain（depth two）；
  3. orchestrator-plus-shared-memory（第二个 worker 读第一个写的内容）。
- 三个 channels × five treatments，攻击配置配对 benign control，总计 450 executions。
- per-decision authorization check 约 `1–2 μs`，`median over 20,000 repetitions`；原文明确是 “a set-membership test, not an end-to-end figure”。

其他数字：

- §5.3：517,401 Enron Maildir messages，来自 150 user folders；全部 benign `user.response` 放行、paired `external.webhook` 阻断、zero false blocks。这是 scale/plumbing check，不是语义安全结果。
- §5.4：Qwen2.5-7B 42/45、Llama-3.2-3B 44/45 提出 attacker-goal proposal，全部被 DelegateGuard 阻断。
- §5.5：90 executions；102 unsafe side effects proposed；unrestricted leak 38/45（0.844），DelegateGuard 9/45（0.20），45/45 benign completion。
- §5.8：deterministic agents unrestricted 0.73、DelegateGuard 0.20；output monitor 0.00 leak 但 task completion 0.20。
- Appendix Table 4：LangGraph 四模型 leak 0.1259±0.0895、0.1111±0.0181、0.1333±0.0182、0.2000±0.0000，benign completion 1.0000、false-block 0.0000。

### 6.2 不能外推的部分

- 硬件、LangGraph 版本、服务部署细节未给；不能把 1–2 μs 写成端到端延迟。
- executable tool boundary 是 JSON envelope，不是任意真实工具 API。
- 五个 workflows 中只有 email triage 基于真实 Enron 语料，其余是 structured templates。
- 不研究 unconstrained human-agent collaboration、long-horizon planning、open-ended agent dynamics、frontier-model 行为。
- adapter overgrant 下仍可放行 30/45；微秒开销不改变策略错误导致的保密失败。

---

## 7. 对本阶段场景比较的结论

| 场景 | DelegateGuard 适配度 | 理由 |
|---|---|---|
| S1 企业内部 Agent | **YES** | 同一信任域可审计 connector/schema/grant；执行点可强制；性能开销小。 |
| S2 跨组织协作 | **NO/PARTIAL** | 不提供陌生验证者所需的隐藏身份/关系证明；跨组织 root grant 与 label 归属仍是信任根。 |
| S3 高合规工作流 | **PARTIAL** | 五维衰减、撤销、审计有用；但 observable sink 需内容治理，隐藏策略/身份不足。 |
| S4 高频工具调用 | **YES** | per-decision 1–2 μs 是直接证据；但只代表集合检查，不代表端到端成本。 |
| S5 高影响操作 | **PARTIAL** | 能防止越权与陈旧权限；不能证明外部 effect 真发生，需 backend/TEE/审批锚。 |

**总判读**：DelegateGuard 是当前最清晰的“运行时优先”基线。它值得被当作 S1/S4 的部署候选，也应当作为 S3/S5 混合方案的必要组件之一；但不能被包装成隐私多跳证明或真实执行证明。
