# PIVOT-1 — 研究决策

**阶段**：PIVOT-1 多跳委托授权研究可行性审查  
**日期**：2026-11-30  
**最终决策**：`NO-GO`  
**PAPER_GO**：`NO`

---

## 1. 决策句

多 Agent 委托链中的“逐跳权限衰减、隐藏身份/委托关系/属性、预算守恒、撤销与陌生人可验证授权”已经被 DAC、ZKM 与 CVA 等全文级工作覆盖；剩余“实际执行绑定”问题是 B.1.1/B.2.1 已确认的外部执行信任根问题，不构成新的密码学原语或可组合安全性质。因此本路线不进入形式化设计与实现。

---

## 2. 为什么不是 GO

GO 要求“存在明确且值得进一步验证的研究缺口”。本阶段未满足：

| 要求 | 结果 |
|---|---|
| 与最接近工作有具体差异 | 有差异但不足以形成新性质 |
| 差异重要性已证明 | 否 |
| 无法由现有组件组合得到 | 否 |
| ZKP 必要性已证明 | 否 |
| 可量化、非工程拼接贡献 | 未找到 |

决定性全文证据：

- **BCCKLS 2009 DAC**：匿名、不可链接、多跳 level-L 链，正式 anonymity/unforgeability。
- **ZKM v0.1.0-draft**：hidden principal/cap/history，stranger verifiability，cap conservation，revocation。
- **ZKM Non-Financial Effect Profiles**：资源/目的隐藏 scope、profile 绑定、单调衰减、链式撤销语义，并明确 backend 边界。
- **CVA**：请求绑定授权 ZK 证明，runtime execution binding 明确 Open。

---

## 3. 为什么不是 NARROW

可以把问题窄化为“非金融 effect profile 的隐藏多跳授权 + 具体工具调用绑定”，但 ZKM 非金融框架已定义：

- effect profile 类型系统与绑定；
- conserved quota / reusable permission / single-use action lifecycle；
- 资源、目的、duration、attenuation、depth、disclosure 维度；
- profile switch / binding switch / widening / unit increase / blinding reuse 禁止规则；
- backend necessary-not-sufficient 执行边界。

DAC 提供隐藏多跳链，CVA 提供请求绑定。把三者对齐 public inputs、commitment domains 与 registry 是工程协议设计，不是新的研究问题。

---

## 4. 为什么不是 PIVOT

相邻缺口是：

- 资源 owner 是否真有被声明权限；
- 后端是否真的执行 effect；
- 回执密钥是否绑定可信 measurement/代码；
- 恶意适配器在 T1 下能否伪造自洽执行证据。

这些在 B.1.1 与 B.2.1 已被审查：

- E2.1 10/10 执行后检测；
- E2.2 100/100 合法密钥自洽虚假回执未检出；
- TEE/RA 与 receipt 单独不足以证明应用级执行；
- ZKP 不能建立外部执行真实性。

继续把这些包装为“多跳委托密码学”会重复既有 NO-GO，不发现新的独立切口。

---

## 5. 本阶段完成了什么

1. 深审五类相关工作，全部给出一手来源与证据等级。
2. 把任务包的形式化关系改写成可证伪模型，指出 `B_{i+1}≤B_i` 不足以表达预算守恒。
3. 分离 D（委托链）、A（授权绑定）、E（外部执行）三层，并用 B.1.1 实测支持非蕴含关系。
4. 建立隐私泄露函数与六项隐私性质，指出低熵字段必须盲化。
5. 梳理信任根、撤销与策略版本，明确 ZKP 不能建立根策略真实性。
6. 建立八基线公平比较，确认候选联合关系是标准合取 + 外部信任根。
7. 逐条回答十条证伪问题；十条均不支持 GO。

---

## 6. 结论边界

本阶段不得被写成：

- 已证明不存在任何相关工作；
- DAAC-CR 与 2026 DAC-from-legacy 已全文核查；
- ZKM 非金融 profile 已可部署或已激活；
- TEE 或 ZKP 已解决所有执行绑定；
- 当前 Agent MVP 已具备多跳隐私授权；
- “NO-GO”意味着 R6 或 B.1/B.2 历史工作无效。

本阶段完成的是：用全文级近邻、规范级设计和仓库内原始实验证据，判定该交叉研究方向不值得进入实现。

---

## 7. 最大证据缺口

1. DAAC-CR 最终 IEEE TIFS 全文未取得；ePrint 版本已 withdrawn，故只按 `ABSTRACT` 使用。
2. DAC from legacy credentials 2026 的 PDF 被 403 拦截，只按官方摘要使用。
3. ZKM 非金融 profile 明确仍为 reserved，当前快照无法激活；本阶段评价的是规范级覆盖，不是已部署系统。
4. 未做 proof size / verify time 对比实验；由于结论是 NO-GO，不需要为包装贡献而补做工程 benchmark。

---

## 8. 停止点

提交、推送并核验远端 SHA 后停止，等待用户独立审查。不启动形式化设计，不写电路，不修改现有 Agent MVP、R6 或其他冻结分支。
