# S5.2-D.1 — 六条攻击时序与形式化证伪

**场景**：\(A_1,A_2\) 内容相同，\(k_1\neq k_2\)。  
**判定值**：BLOCKED / PARTIAL / FAILED / NOT_APPLICABLE。

---

## T1 — A1 事件冒充 A2 执行证据

### 时序

```text
1. Gateway 为 A1 生成 k1，Journal[k1]=(A1,d,INTENT1)
2. Gateway 为 A2 生成 k2，Journal[k2]=(A2,d,INTENT2)，Q1=Q2
3. Provider 处理 A1 对应请求，签发 E1，jti=J1,txn=T1
4. 攻击者把 E1 提交为 A2 的执行证据
```

### 判定

| 方案 | 结果 | 理由 |
|---|---|---|
| A | PARTIAL / FAILED（外部） | Journal 可标明 E1→A1，但外部审计者若不信任 Journal，无法从 E1 看出它属于 A1 而非 A2。 |
| B | PARTIAL（外部） | Provider 内部映射可查 k1→T1，但签名事件未携带 k；第三方仍需信任 Provider 查询接口。 |
| C | BLOCKED | `E1.request_ref=k1≠k2=A2.k`，且 `request_digest` 相同也不能弥补实例不同。 |

### 结论

P1 的最小可独立验证条件：Provider 签名事件必须携带 `request_ref`。

---

## T2 — Provider 已提交，HTTP 响应丢失

### 时序

```text
1. Gateway 以 k1 发送请求
2. Provider 原子提交成员变更与事务记录 T1
3. HTTP 响应在网络中丢失
4. Gateway 重试同一 k1、同一 Q
```

### 判定

| 方案 | 结果 | 理由 |
|---|---|---|
| A | PARTIAL | RFC 9967 异步模式下 `Set-Txn/txn` 可用于查找后续 SET；依赖事件可得与 Journal 记录。 |
| B | BLOCKED（恢复成功） | 强化 B 要求持久化 Key/指纹/原事务/结果；重试返回原事务结果。 |
| C | BLOCKED | 继承 B，并可用签名 SET 的 request_ref/digest 独立确认。 |

### 结论

B 对响应恢复是充分增量；C 对恢复不是必要条件。

---

## T3 — 相同 Key、不同 PATCH Body

### 时序

```text
1. Gateway 以 k1 发送 PatchBody=P1
2. Provider 处理并记录 fingerprint=f1
3. 攻击者或错误客户端以 k1 发送 PatchBody=P2≠P1
```

### 判定

| 方案 | 结果 | 理由 |
|---|---|---|
| A | NOT_APPLICABLE / FAILED | A 未定义 Idempotency-Key 行为。 |
| B | BLOCKED（强化基线） | fingerprint 必选；同 Key 不同 Body 失败，草案建议 422。若未启用 fingerprint，会被错误当重复请求。 |
| C | BLOCKED | 继承 B；额外检查 `request_digest` 不匹配。 |

### 结论

B 的“支持 Idempotency-Key”必须写成强制 fingerprint 的强化 Provider 基线，不能引用 draft-09 的 `MAY compute` 直接成立。

---

## T4 — 不同 Key、相同 PATCH Body

### 时序

```text
1. Gateway 以 k1 发送 Q
2. Provider 处理 T1，成员添加成功
3. Gateway 以 k2≠k1 发送相同 Q
4. Provider 按不同请求处理 T2
```

### 判定

| 方案 | 结果 | 理由 |
|---|---|---|
| A | PARTIAL | Journal 可记录两笔不同审批，但外部无法独立区分事件归属。 |
| B | BLOCKED（正确处理差异） | draft-09 §2.4：不同 Key 是不同请求，即使 fingerprint 相同也分别处理。 |
| C | BLOCKED | E1/E2 分别携带 k1/k2；第二个请求可能因 RFC 7644 NO_OP 得到 `NO_CHANGE`。 |

### 结论

不同 Key 相同请求不应被当成重放；但可能因 NO_OP 而没有实际状态变化，必须靠 outcome 区分。

---

## T5 — 旧 jti / txn / request_ref 被重放

### 时序

```text
1. Provider 为 A1 签发 E1=(jti=J1,txn=T1,request_ref=k1)
2. 攻击者在 A2 的审计中重放 E1
3. 或同一 E1 被提交给多个离线验证者
```

### 判定

| 方案 | 结果 | 理由 |
|---|---|---|
| A | PARTIAL | jti 可检测同一 SET 重复接收；txn 可检测同事务重复 SET；但 Journal 是本地状态。 |
| B | PARTIAL | Provider 可识别同 Key/同事务重试；外部仍不能仅凭旧 SET 判断其是否已被其他审批消费。 |
| C | PARTIAL / BLOCKED（跨审批） | 对不同 k 可拒；对同一 E 提交给多个验证者，必须有共享 replay ledger 或 nullifier。 |

### 结论

P3 的完整表达需要区分：

```text
jti       → 同一 token 不重复消费
txn       → 同一 Provider 事务不重复消费
request_ref → 同一客户端请求实例不重复消费
```

三者不能替代；且全局 replay resistance 不能只靠事件字段，必须依赖验证方消费状态。

---

## T6 — PATCH 成功但属于 NO_CHANGE

### 时序

```text
1. 审批 A1 允许 add member m 到 Group g
2. m 已经是 g 的成员
3. Provider 处理 PATCH 成功
4. 返回 200/204 与 version=结果 ETag
```

### 判定

| 方案 | 结果 | 理由 |
|---|---|---|
| A | FAILED | RFC 7644 §3.5.2.1：目标值已存在时可不改变资源并成功返回。 |
| B | FAILED | HTTP 成功与持久化结果仍不区分成员集合是否变化。 |
| C | PARTIAL | 若扩展 `outcome=NO_CHANGE` 并由 Provider 签名，可区分；但这是 Provider 自证，不是前后状态密码学证明。 |

### 结论

`version` 是结果资源 ETag，不是前后状态 Merkle Root。`prov:patch:full` 携带处理的 PATCH 命令，不证明成员集合发生哪种变化。

---

## 7. 攻击时序总表

| 攻击 | A | B | C | 主要防线 |
|---|---|---|---|---|
| T1 A1 事件冒充 A2 | PARTIAL/FAILED | PARTIAL | BLOCKED | 签名 request_ref |
| T2 响应丢失 | PARTIAL | BLOCKED | BLOCKED | 持久化 Key/结果 |
| T3 同 Key 异 Body | N/A/FAILED | BLOCKED | BLOCKED | 强制 fingerprint/digest |
| T4 异 Key 同 Body | PARTIAL | BLOCKED | BLOCKED | 不同 Key 分别处理 |
| T5 旧 jti/txn/request_ref 重放 | PARTIAL | PARTIAL | PARTIAL/BLOCKED | replay ledger/nullifier |
| T6 PATCH NO_CHANGE | FAILED | FAILED | PARTIAL | outcome 扩展；前后状态承诺 |

---

## 8. 证伪结论

1. B 解决故障恢复，不解决外部实例归属。
2. C 的独立验证价值成立，但只在非隐私模型中已经可证；隐私版仍未证明。
3. `request_ref` 本身不是 ZKP 创新；其价值是作为 Provider 签名事实。
4. jti/txn/request_ref 三者都不足以单独提供全局 replay resistance。
5. NO_CHANGE 是状态语义缺口，不是请求实例绑定缺口。
6. 前后状态证明需要额外 Provider 输出，不能由 ETag/version 替代。
