# T53 第 1 部分：离线威胁检测模型

在 x86 的 Python 3.11 上，从固定版本的公开数据训练两个随机森林：TLS 流量二分类及 DGA 域名二分类。不访问现网数据、不训练负载内容、不解析或执行恶意程序。

## 一键训练与验证

从仓库根目录执行：

```sh
cd offline/ml
python3.11 -m venv .venv
.venv/bin/python -m pip install -r requirements-test.txt
.venv/bin/python train.py
```

训练命令下载并校验 SHA-256（[来源与摘要](datasets.py)），输出 `artifacts/{tls,dga,report}.json`。也可将已验证的数据文件放到 `data/` 后加 `--offline`；`--data-dir` 和 `--output-dir` 可指定目录。数据与模型文件不纳入 Git。仅训练时可以安装 `requirements.txt`。鲲鹏可在安装命令后加 `-i https://pypi.tuna.tsinghua.edu.cn/simple`。

`bash offline/ml/check.sh`（仓库根目录执行）也是 `tools/ci_local.sh` 的必过项。门禁使用测试内的小型构造夹具，不联网；若依赖未安装则明确失败，可用 `PROBE_ML_PYTHON` 指定其它已准备的 Python 3.11。覆盖率门槛为 70%。

### 第三方依赖

| 名称 | 版本 | 许可证 |
|---|---|---|
| scikit-learn | 1.5.2 | BSD-3-Clause |
| NumPy | 1.26.4 | BSD-3-Clause |
| SciPy | 1.13.1 | BSD-3-Clause |
| joblib | 1.4.2 | BSD-3-Clause |
| threadpoolctl | 3.5.0 | BSD-3-Clause |
| coverage.py（仅测试） | 7.6.12 | Apache-2.0 |

上述版本仅在隔离的离线 Python 环境中使用，不将依赖或 wheel 打包给在线组件。NumPy/SciPy 的公开 Linux wheel 动态装载 OpenBLAS（BSD-3-Clause）和编译器运行库（GCC Runtime Library Exception）；本项目不拷贝或链接 GPL 源码。

## 设计决策

- 两个模型共用固定种子 53、96 棵树、最大深度 14、每叶最少 5 个训练样本、类别加权和单线程训练，正类阈值固定 0.5，不在测试集上调参。
- **TLS**：[Stratosphere CTU-50 公开 TLS 聚合特征](https://github.com/stratosphereips/ml-detectors-ctu-50/tree/376cc7c8aaa66ae7a3e38ea5aae526695a286154/ctu-50-features)。每行是同源/目的 IP、目的端口、协议及时间窗口下的流集合，不是单条会话。只用 TCP 中的良性客户端 `Benign` 与恶意捕获 `Malicious`，排除未知背景、客户端受到的外部攻击及人工 MITM。特征是流数、持续时间的均值/标准差、连接间周期的均值/标准差、TLS/SSL 版本比例、自签名率、证书 CN/SNI 一致率，以及双向总字节各除以对应包数得到的平均包长。不用 IP、端口、日期、捕获编号或标签详情做特征。按整个客户端或恶意捕获组分层留出约 30% 的组（组名排序后用种子 53 抽样）；其余训练。测试组是 Client3/7/9 与 Botnet-327-2、Botnet-346-1。
- **DGA**：[OpenSetDGA-Detection](https://huggingface.co/datasets/ThanhPhuongtphz/OpenSetDGA-Detection/tree/bf071dd42a4a2bbf2f6ba6931ee855ba61ec8141) 的 Tranco 良性域及 chrmor/Netlab 360 DGA 样本。使用上游 `known/train.csv`、`known/test_known.csv` 及未知家族测试清单；不使用验证集或未知 OOD 清单。输入为已做公共后缀处理的注册域名（eTLD+1，ASCII 或 IDNA A-label），折叠大小写及末尾根点后只取首标签。对同词干异类标签全部剔除，同词干同标签优先保留在训练集，其次已知测试集，最后未知家族测试集；相同词干从不跨集合。特征为词干长度、不同字符比例、数字/连字符/元音比例、字符/相邻二元组 Shannon 熵（以 2 为底）及最长连续 ASCII 辅音长度。后缀、查询对象的来源和 DGA 家族不用于预测。
- T12 已有 `dns_qname`、`tls_version`、`tls_sni`、证书字段与会话时间/双向字节包数，但没有 CTU-50 聚合特征的生产投影。第 1 部分使用模块内数据适配器，不改冻结接口、不接生产 ClickHouse，也不将聚合字段冒充单条 T12 话单。DGA 消费者须先从 `dns_qname` 派生注册域名，不直接传完整子域名。

## 公开数据基准

以下为 x86_64 / Python 3.11.18 实际运行结果。正类分别为恶意 TLS 流集合和 DGA。准确率 = (TP+TN)/总数，召回率 = TP/(TP+FN)，误报率 = FP/(FP+TN)。分母为零时报告 JSON 写 `null`。

| 模型 / 测试集 | 训练负 / 正 | 测试 TN / FP / FN / TP | 准确率 | 召回率 | 误报率 |
|---|---:|---:|---:|---:|---:|
| TLS 按捕获组留出 | 26,744 / 806 | 9,239 / 1 / 599 / 1 | 93.90% | 0.17% | 0.01% |
| DGA 已知家族 | 152,758 / 160,055 | 16,324 / 2,194 / 4,222 / 15,730 | 83.32% | 78.84% | 11.85% |
| DGA 未知家族（仅正样本） | 同上 | 0 / 0 / 33,767 / 16,232 | 32.46% | 32.46% | 不适用 |

DGA 清理时剔除 8,650 条重复词干与 67 条标签冲突记录。数据仅用于公开基准；公开可访问不代表可再分发或用于商业部署（chrmor 上游说明仅授权研究用途，CTU 子仓库未提供显式条款）。本仓库不分发原始数据或据其训练的模型；商用前须另行核实授权。

## 模型导出与下发

第 1 部分导出 UTF-8 JSON `probe-rf-v1`，只含数值和结构，不使用 Pickle、动态代码或 Python 对象。顶层字段：`format`、`task`（`tls` / `dga`）、`feature_schema`（`tls-v1` / `dga-v1`）、`features`（严格按 [features.py](features.py) 顺序）、`positive_threshold`、`trees`。树是节点数组，根为索引 0；分支节点含 `feature`（输入列下标）、`threshold`、`left`、`right`，叶节点只含 `positive_probability`。

加载器无需 Python：先按特征合同构造有限数值向量，输入转换为 IEEE 754 binary32，再提升到 binary64，与节点阈值比较（小于等于走 `left`）。用 binary64 累加各棵树的正类概率，取平均值；大于等于 `positive_threshold` 判为正。TLS 缺失的周期/CN-SNI 字段按上游约定用 -1，零包方向的平均包长也为 -1；不兼容特征合同不可拿零补齐。

下发协议留待第 2 部分定稿：拟复用实现方案 3.14 的 probe-ctl → Unix Socket 控制消息/大对象共享内存文件 → 接收端验证并原子换版；接收端须在发布前验证版本、摘要、特征合同、取值范围、节点边界及无环结构，拒绝后保留旧版。在线/近线加载器、消息字段、ACK 与回滚尚未实现；本节不是已可用的线协议。

## 已知限制

- TLS 虽然整体准确率高，按捕获组留出的正类只检出 1/600；远不足以部署。捕获组很少且类不平衡，平均包长不能替代逐包序列；CTU-50 未给出可训练的 JA3/JA4 与独立证书过期字段。不报告未验证特征的检出能力。
- DGA 仅做词法检测，不覆盖 DNS 隧道或 Fast-Flux。Tranco 正常样本代替部署流量，固定数据无法量化时间漂移；未知家族只有正样本，不能测该集合的误报率。

## 需求对照与进度

| 需求 | 本分片完成情况 |
|---|---|
| DP-ANO-04 | DGA 词法基线与已知/未知家族评估 |
| DP-ANO-06 | TLS 握手、包长与时序聚合特征分类基线；JA3/JA4、独立过期特征及上线尚未覆盖 |
| DP-ANO-07 | 流量基线与资产画像留第 2 部分 |
| 实现方案 4.3/4.4 | x86 可复现离线训练与临时模型快照；不包含生产定时调度和下发 |

- **已完成**：TLS/DGA 训练、公开数据评估、无 Python 依赖的 JSON 推理格式与本地门禁。
- **未完成**：流量基线、资产画像、正式模型制品与下发协议；生产 TLS 投影和上线验收未接入。
- **下一步**：本 PR 合入后，在 `feature/T53-part2` 按 [T53 第 2 会话](../../docs/AI开发提示词.md#t53-离线模型训练) 继续。
