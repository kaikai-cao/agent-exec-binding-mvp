# S5.1 — 密码学隐私优先方案 B

**方案定义**：B = DAC / 匿名凭证 / ZKM / ZKM Non-Financial Profiles / CVA 等密码学关系证明。  
**固定场景**：\(\Delta=\operatorname{Grant}(p,r,o,t_{\mathrm{exp}})\)。  
**纪律**：不把规范写成部署，不把 PoC 写成完整系统，不把关系证明写成执行证明。

---

## 1. B 的目标与边界

B 试图回答的是：

```text
外部审计者能否在不知道 p、r、o 完整值的情况下，
独立验证 Delta 来自合法授权链、满足策略条件、并对应合法状态转换？
```

B 不天然回答：

- 生产 IAM 是否真的应用 \(\Delta\)；
- root policy 对现实世界是否正确；
- 执行后端是否没有绕过；
- 低熵资源名是否已安全隐藏；
- 证明系统实现是否无漏洞。

证据等级：`INFERRED`；相关边界由 DAC/ZKM/CVA 原文支持（`FULL TEXT`）。

---

## 2. 强制比较对象

| 对象 | 隐藏能力 | 授权谓词 | 状态/预算 | 外部验证 | 成熟度 | 证据 |
|---|---|---|---|---|---|---|
| BCCKLS DAC | 隐藏 principal 与委托链，匿名不可链接 | level-L 链合法性 | 无可消费预算 | 陌生人可验证链 | 理论构造，`FULL TEXT` | PIVOT-1.1 P6 |
| DAC 近邻 | 隐藏签发者/委托者、深度/时间限制 | 部分属性约束 | 未证预算守恒 | 凭证验证者 | `ABSTRACT`，弱证据 | PIVOT-1.1 P7 |
| ZKM base | 隐藏 principal、original cap、spend history | valid/unrevoked/cap/exp/policy | cap conservation | stranger verifiability | `SPECIFIED=YES`, `IMPLEMENTED=PARTIAL`, `DEPLOYED=UNKNOWN/NO`, `BENCHMARKED=UNKNOWN/NO` | `FULL TEXT` |
| ZKM-NF | 低熵 resource/purpose scope blinding；隐藏授权细节 | monotone attenuation、depth、duration、artifact binding | authority consumption, not effects | mandate proof necessary but never sufficient | `SPECIFIED=YES`, `DEPLOYED=NO (reserved)` | `FULL TEXT` |
| CVA | 关系层形式化；identity/authorization/execution evidence 分离 | request binding 形式化 | runtime execution binding Open | PoC Groth16 | `SPECIFIED=YES`, `IMPLEMENTED=PARTIAL`, `DEPLOYED=UNKNOWN/NO`, `BENCHMARKED=NO` | `FULL TEXT` |
| 匿名凭证 / 隐私 ABAC | 可隐藏属性 | 可证明属性谓词 | 通常无全局状态 | 验证者依赖 issuer/VK | 不等同本场景完整系统 | B.1 承接，`UNKNOWN/PARTIAL` |

---

## 3. 任务包强制问题逐项判断

### 3.1 能否隐藏被授权主体、资源和操作范围？

**判定：PARTIAL / YES（在合适承诺与证明设计下）。**

- DAC：可隐藏 principal 与委托链，但不直接隐藏任意资源/操作语义。
- ZKM base：明确 verifier 不学 principal identity、original cap、prior spend history；但 base effect 限定 value transfer。
- ZKM-NF：规定 `resource_scope`、`purpose_scope` 低熵，必须 blinding；禁止 resource/purpose widening、profile switch、binding switch。
- CVA：提供关系定义，但没有完整实现本场景隐藏 \(p,r,o\)。

对本场景正确写法：

```text
p: 可由 DAC/ZKM/匿名凭证隐藏；
r: 低熵，必须 hiding commitment + blinding，不能只给 hash；
o: 必须编码进 effect/operation profile 并证明未扩大；
t_exp: 可证明“未过期/在窗口内”，不必公开具体时间戳。
```

证据：`FULL TEXT` + `INFERRED`。

### 3.2 能否让外部审计者独立验证授权谓词？

**判定：YES（关系层），但依赖 trusted VK/issuer 与公开输入设计。**

可证明的关系形式：

\[
\exists w: \operatorname{VerifyAuth}(\pi_A, Com(p), Com(r), Com(o), t_{\mathrm{exp}}, policy\_v, revocation\_root, ctx)=1
\]

DAC/ZKM/CVA 都提供或支持类似关系的一部分。  
但必须明确：

- 证明来自合法 root 链；
- 证明当前 \(\Delta\) 与链绑定；
- 证明 policy version、nonce、revocation root 与上下文一致；
- 不把证明解读为外部副作用发生。

证据：`FULL TEXT` + `INFERRED`。

### 3.3 能否证明授权变更对应的旧状态和新状态？

**判定：PARTIAL。**

B 可以证明关系：

\[
R_{\mathrm{new}}=\operatorname{Apply}(R_{\mathrm{old}},\Delta)
\]

但前提是：

- \(R_{\mathrm{old}}\) 的状态根来自可信或可验证状态源；
- \(\Delta\) 的承诺与授权证明共享；
- 状态转换关系被正确编码；
- revocation root 与 policy version 绑定。

R6 B1/B2 的状态转换证明机制可作为一个设计参照，但不是本场景生产 IAM 更新证明。ZKM 提供 authority conservation，不等同任意生产策略状态转换。

证据：`FULL TEXT` + `INFERRED`。

### 3.4 撤销根、策略版本、有效期和 nonce 是否绑定到同一关系？

**判定：标准设计可做到，但现有系统不自动完成本场景绑定。**

所需共享变量：

```text
Com_Delta
Com(p), Com(r), Com(o)
policy_v
chain_v
revocation_root
nonce
ctx_hash
R_old, R_new
```

ZKM-NF 对绑定与单调衰减有强规范；ADR-0030 对 policy/chain version 有强运行时实现；CVA 强调证据分离。  
但本场景的完整共享绑定关系是 `INFERRED` 设计条件，不是某个现成系统已部署事实。

### 3.5 证明生成和验证成本是否有实际测量依据？

**判定：NO / UNKNOWN。**

- CVA：无 benchmark。
- ZKM base：规范无 proof time / verify time / proof size / gas / throughput 数字。
- ZKM-NF：公开快照无性能数据；profile 仍 `reserved`。
- DAC：理论构造不能推出本场景成本。

因此不能声称 B 或 C 有性能优势，也不能用缺数字本身证明它一定更差。只能列为后续测量缺口。

---

## 4. B 对本场景的覆盖矩阵

| 层级 | 覆盖度 | 理由 |
|---|---|---|
| D | YES / PARTIAL | DAC/ZKM 强于隐藏关系；但 root policy 现实真实性仍是外部信任根。 |
| A | YES（关系层） | 可证明 \(\Delta\) 满足谓词且不暴露明文。 |
| ST | PARTIAL | 可证明抽象状态转换，但根来源与生产应用仍需外部证据。 |
| E | NO | ZKP 不能证明外部副作用真实发生。 |
| 陌生人验证 | YES / PARTIAL | ZKM/DAC 提供 stranger verifiability 基础；ZKM-NF 未部署。 |
| 成本 | UNKNOWN | 无本场景可比 benchmark。 |

---

## 5. B_ADVANTAGE 何时成立

只有在以下条件全部成立时，B 相对 A 才有明确优势：

```text
B1: 外部审计者不信任网关审计视图；
B2: p/r/o 必须隐藏，且低熵字段使用 hiding commitment + blinding；
B3: 审计者必须独立验证授权谓词；
B4: 验证者愿意承担 proof 生成/验证与 VK 管理成本；
B5: ST/E 的额外信任根被明确接受，而不是误认为 ZKP 已解决。
```

即便如此，B 仍不单独覆盖 E；所以对本固定场景，B_ADVANTAGE 的严格形式应是“B 在关系隐私层优势明确”，而不是“B 完整优于 A”。

---

## 6. 成熟度结论

```text
CVA:
  SPECIFIED=YES
  IMPLEMENTED=PARTIAL
  DEPLOYED=UNKNOWN/NO
  BENCHMARKED=NO

ZKM base:
  SPECIFIED=YES
  IMPLEMENTED=PARTIAL
  DEPLOYED=UNKNOWN/NO
  BENCHMARKED=UNKNOWN/NO

ZKM Non-Financial Profiles:
  SPECIFIED=YES
  IMPLEMENTED=UNKNOWN
  DEPLOYED=NO (reserved)
  BENCHMARKED=UNKNOWN
```

---

## 7. 判定

B 是隐私关系层的强基线，不是完整高影响权限变更系统。

- 若只需要隐藏关系并给陌生人验证，B 有明确价值；
- 若需要证明生产权限变更真实生效，B 必须接外部状态观察；
- 若审计者信任内部网关，B 的成本与信任根迁移通常不值得。
