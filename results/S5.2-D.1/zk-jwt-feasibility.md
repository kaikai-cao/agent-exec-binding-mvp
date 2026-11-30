# S5.2-D.1 — ZK JWT 对 P4 的可行性边界

**问题**：能否用已有 ZK JWT / 匿名凭证方案完成 P4，即审计者验证 P1–P3 但不获得真实成员 ID 和 Group ID？

---

## 1. 结论先行

```text
P4_FEASIBILITY = PLAUSIBLE
P4_OUT_OF_BOX = NO
ZK_INCREMENTAL_VALUE = UNPROVEN
PAPER_GO = NO
```

已有 ZK JWT / proof-of-possession 路线原则上可以证明“知道一份由 Provider 签名的 JWT/SET，并且其中若干隐藏 claim 满足相等/谓词关系”，因此可作为 P4 的候选技术底座。  
但这不是现成方案直接套用，也不能推出真实状态变化。

---

## 2. 已有能力

### 2.1 可借鉴的能力

Crescent 公开仓库说明其库可生成 JWT/mDL credential possession proof：

- holder 不直接发送 credential，而发送 proof；
- 可保持部分 claim 私有；
- 支持 selective disclosure；
- 支持 unlinkable presentation proof；
- 支持 RS256 JWT、device-bound JWT、mDL 参数集；
- 代码明确 disclaimer：未安全审计，不应生产使用。

证据等级：`IMPLEMENTATION`（公开仓库）+ `ABSTRACT/DRAFT`（IACR ePrint 报告）。

zk-creds 等既有工作承接 B.1：`META_FULL / MECHANISM_ABSTRACT`。它们说明“证明持有已有签名凭证并选择性披露属性”已有强基线。

### 2.2 对本场景的映射

如果 Provider SET 是 JWT/SET 且签名算法受支持，可构造：

\[
\begin{aligned}
Prove\{ &E,A: \\
& VerifyProviderSig(E) \\
&\land E.request\_ref = A.request\_ref \\
&\land E.request\_digest = A.request\_digest \\
&\land A.policy\_valid=1 \\
&\land E.outcome\neq REJECTED \\
&\land MemberID, GroupID, PatchBody\ hidden \}
\end{aligned}
\]

这样审计者只看到证明和有限公开输出，不直接看到成员和 Group 标识。

---

## 3. 不能现成套用的原因

### 3.1 claim 结构与 SET 事件嵌套

RFC 9967 SET 的事件数据位于 `events` claim 下面的嵌套 JSON 对象。现成 ZK JWT 电路通常针对扁平 JWT claims 和固定披露策略；要支持 SET 必须：

- 固定事件 URI；
- 规范化嵌套 claim 路径；
- 约束 `request_ref/request_digest/outcome` 所在位置；
- 防止攻击者替换未覆盖的 unprotected 字段。

### 3.2 签名算法与成本

Crescent 支持 RS256、ECDSA mDL 等；不同签名在 ZK 中成本差异很大。本阶段没有测量：

- proving time；
- verification time；
- proof size；
- setup / VK 管理；
- 对每事件生成证明的运维成本。

不能声称成本可接受。

### 3.3 SD-JWT 与 ZK proof of possession 不同

普通 SD-JWT 提供选择性披露，但不自然提供不可链接的零知识 possession proof。P4 若要求审计者不获得成员/Group ID，且不同展示不可链接，需要 ZK proof of possession 或匿名凭证式展示。

### 3.4 replay ledger 仍在证明外

ZK proof 可以证明一份签名的 request_ref 匹配审批，但不能单独证明该 proof/SET 从未被别的审计流程消费。仍需：

- jti nullifier；
- txn nullifier；
- request_ref nullifier；
- 或共享消费账本。

### 3.5 不证明状态真实变化

ZK JWT 证明 Provider 签过某些 claims。若 claims 中只有 `outcome=APPLIED` 和 `version=ETag`，证明的是 Provider 这么声明，不是成员集合真的变化。前后状态证明仍需独立机制。

---

## 4. 与 C 的关系

- 非隐私版 C：Provider 直接签名 `request_ref/request_digest/outcome`，审计者直接比较。
- 隐私版 C：再对这些签名字段的持有与相等关系做 ZK proof，隐藏成员和 Group ID。
- ZK 增量：仅出现在“审计者不应看到身份信息但需独立验证”的部署条件中；若审计者可看到这些字段，直接签名验证更便宜。

---

## 5. 需要回答的反证问题

### “现有签名 + 选择性披露能否完成 P4？”

PARTIAL。若只要求不公开部分 claim，SD-JWT 或服务端脱敏视图可能足够；若要求不可链接和隐藏全部身份 claim，需 ZK possession proof。

### “现有 ZK JWT 是否已解决本问题？”

NO。它们解决凭证持有与属性谓词；本问题还涉及：

```text
SET 事件嵌套结构 + Idempotency/request_ref 实例语义
+ replay ledger
+ outcome/状态语义
```

### “是否值得实现 Halo2？”

当前没有证据。必须先确定：

1. Provider 签名算法；
2. SET claim 固定结构；
3. P4 是否真需要不可链接；
4. replay ledger 形态；
5. 与直接签名/脱敏视图的成本对照。

---

## 6. 阶段判定

```text
ZK_JWT_CAN_EXPRESS_P4 = PLAUSIBLE
ZK_JWT_OUT_OF_BOX_FOR_SCIM_SET = NO
ZK_JWT_STATE_TRUTH = NO
COST_ADVANTAGE = UNKNOWN
IMPLEMENTATION_GO = NO
```

因此密码学路线保持 `HOLD`，不得提前包装为论文贡献。
