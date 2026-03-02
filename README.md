<<<<<<< HEAD
# 钓鱼网站检测系统

基于机器学习的智能钓鱼网站识别系统，支持**网页特征分析**、**URL语义分析**和**多模态融合检测**。

## 功能特点

- 🔍 **多维度特征提取**：
  - **URL语义分析**：可疑关键词检测、品牌仿冒检测、域名拼写错误检测、威胁性词汇分析
  - **网页特征分析**：HTML结构分析、SSL证书验证、表单检测、iframe检测、弹窗检测
  - **多模态融合**：URL特征与网页特征的融合分析，交叉特征提取
- 🤖 **多种机器学习算法**：随机森林、梯度提升、逻辑回归、SVM、神经网络、集成模型
- 🌐 **Web 界面**：友好的用户界面，实时检测
- 📊 **详细分析报告**：风险等级、风险因素、特征展示
- 🎯 **高准确率**：集成多种模型，提高检测准确率
- 📦 **支持多个数据集**：UCI Phishing Website Dataset（30特征）、Kaggle Phishing Dataset（48特征）

## 项目结构

```
.
├── app.py                 # Flask Web应用
├── data_loader.py         # 数据加载和预处理
├── feature_extractor.py   # 特征提取（URL和网页）
├── model_trainer.py       # 模型训练和评估
├── train.py              # 模型训练脚本
├── example.py            # 使用示例脚本
├── verify_data.py        # 数据验证脚本
├── test_data.py          # 数据测试脚本
├── requirements.txt      # 依赖包
├── templates/            # HTML模板
│   └── index.html
├── static/              # 静态文件
├── models/              # 保存的模型
└── data/                # 数据集目录
    ├── archive/         # Kaggle数据集（可选）
    │   └── Phishing_Legitimate_full.csv
    └── phishing+websites/  # UCI数据集（可选）
        └── Training Dataset.arff
```

## 安装步骤

### 1. 安装依赖

```bash
pip install -r requirements.txt
```

### 2. 准备数据集（可选）

系统支持以下数据集，会自动从多个位置查找：

- **UCI Phishing Website Dataset**

  - 下载地址：https://archive.ics.uci.edu/ml/datasets/Phishing+Websites
  - 支持的文件位置：
    - `data/phishing_uci.csv`
    - `data/phishing+websites/Training Dataset.arff`（推荐）
  - 支持格式：CSV 或 ARFF

- **Kaggle Phishing Dataset**
  - 下载地址：https://www.kaggle.com/datasets/shashwatwork/phishing-dataset-for-machine-learning
  - 支持的文件位置：
    - `data/phishing_kaggle.csv`
    - `data/archive/Phishing_Legitimate_full.csv`（推荐）
  - 支持格式：CSV

**注意**：

- 如果没有真实数据集，系统会自动创建合成数据集用于演示
- 系统会优先加载 Kaggle 数据集，如果不存在则尝试 UCI 数据集
- 可以使用 `python verify_data.py` 验证数据文件是否正确放置

### 3. 验证数据文件（可选）

在训练前，可以验证数据文件是否正确：

```bash
python verify_data.py
```

这会显示找到的数据文件位置和加载测试结果。

### 4. 训练模型

```bash
python train.py
```

训练过程包括：

- 自动加载数据集（优先 Kaggle，其次 UCI）
- 数据预处理和特征工程
- 训练 6 种不同的机器学习模型
- 模型评估和性能比较
- 自动选择最佳模型并保存

训练完成后，模型会保存在 `models/` 目录下。

### 5. 启动 Web 应用

```bash
python app.py
```

然后在浏览器中访问：http://localhost:5000


## 使用方法

### Web 界面使用

1. 打开浏览器访问 http://localhost:5000
2. 在输入框中输入要检测的网站 URL  (测试钓鱼网站：https://test_phishing.html)  需要执行命令  python -m http.server 8000 然后进入网站
3. 点击"开始检测"按钮
4. 查看检测结果，包括：
   - 是否为钓鱼网站
   - 风险等级（高/中/低）
   - 风险因素列表
   - 提取的特征值

### 编程接口使用

```python
from feature_extractor import CombinedFeatureExtractor
from model_trainer import PhishingModelTrainer

# 初始化
extractor = CombinedFeatureExtractor()
trainer = PhishingModelTrainer()

# 加载模型
model = trainer.load_model("ensemble")
trainer.scaler = joblib.load("models/ensemble_scaler.pkl")

# 提取特征
url = "https://example.com"
features = extractor.extract_all_features(url)

# 预测
import pandas as pd
feature_df = pd.DataFrame([features])
feature_array = trainer.scaler.transform(feature_df)
prediction = model.predict(feature_array)[0]
probability = model.predict_proba(feature_array)[0][1]

print(f"预测结果: {'钓鱼网站' if prediction == 1 else '正常网站'}")
print(f"概率: {probability:.2%}")
```

## 特征说明

### URL语义分析特征

- **基础URL特征**：URL长度、域名长度、路径长度、查询参数长度
- **URL结构特征**：URL深度、是否包含IP地址、特殊字符检测（@、-、_等）
- **子域名和TLD特征**：子域名数量、TLD类型和长度
- **协议特征**：是否使用HTTPS
- **语义分析特征**：
  - 可疑关键词检测（secure、verify、account等）
  - 品牌关键词检测（paypal、amazon、microsoft等）
  - 威胁性词汇检测（urgent、suspend、expire等）
  - 域名相似度评分（检测品牌仿冒）
  - 域名拼写错误检测（typosquatting）
- **编码特征**：URL编码检测（%编码）
- **数字和特殊字符特征**：数字数量、特殊字符比例

### 网页特征分析特征

- **基础网页特征**：HTTP状态码、响应时间、内容长度
- **HTML结构特征**：
  - 标题长度、Meta标签数量
  - 链接数量（外部/内部链接）
  - 图片、脚本、iframe、表单数量
  - 输入框数量
- **内容特征**：正文文本长度、链接文本比例
- **安全特征**：
  - SSL证书有效性
  - HTTPS使用情况
  - Favicon检测
  - 自动刷新/重定向检测
- **可疑特征**：
  - 弹窗脚本数量
  - 包含敏感字段的表单（password、credit card等）
- **域名信息**：域名注册时间（通过WHOIS查询）

### 多模态融合特征

- **融合风险评分**：结合URL语义分析和网页特征分析的综合风险评分
- **交叉特征**：URL可疑特征与网页可疑特征的组合分析

## 模型说明

系统支持以下机器学习算法：

1. **随机森林** (Random Forest)
2. **梯度提升** (Gradient Boosting)
3. **逻辑回归** (Logistic Regression)
4. **支持向量机** (SVM)
5. **多层感知机** (MLP)
6. **集成模型** (Ensemble) - 推荐使用

训练完成后会自动选择 F1 分数最高的模型作为最佳模型。

## 技术栈

- **后端**: Flask
- **机器学习**: scikit-learn
- **数据处理**: pandas, numpy, scipy
- **特征提取**: requests, beautifulsoup4, tldextract
- **前端**: HTML, CSS, JavaScript
- **模型保存**: joblib

## 注意事项

1. **首次运行**：需要先训练模型，如果没有真实数据集，系统会自动创建合成数据集
2. **数据文件位置**：系统支持多种数据文件位置，会自动查找最合适的文件
3. **文件格式**：UCI 数据集支持 CSV 和 ARFF 格式，Kaggle 数据集支持 CSV 格式
4. **检测速度**：检测某些网站可能需要较长时间（需要访问网页内容）
5. **反爬虫**：某些网站可能有反爬虫机制，可能导致特征提取失败
6. **网络连接**：SSL 证书验证和网页访问需要网络连接
7. **依赖安装**：确保已安装所有依赖，特别是 scipy（用于读取 ARFF 文件）

## 数据集说明

系统支持以下两个标准数据集：

### 1. UCI Phishing Website Dataset

- **来源**：UCI机器学习仓库
- **链接**：https://archive.ics.uci.edu/ml/datasets/Phishing+Websites
- **大小**：约10MB
- **特征数量**：30 个
- **文件格式**：CSV 或 ARFF
- **特征类型**：URL 特征、域名特征、网页特征等
- **推荐位置**：`data/phishing+websites/Training Dataset.arff`

### 2. Kaggle Phishing Legitimate Dataset

- **来源**：Kaggle
- **链接**：https://www.kaggle.com/datasets/shashwatwork/phishing-dataset-for-machine-learning
- **大小**：约50MB
- **特征数量**：48 个
- **文件格式**：CSV
- **特征类型**：更丰富的特征，包括 DNS 记录、端口信息、网页结构等
- **标签列**：CLASS_LABEL（系统会自动转换为 label）
- **推荐位置**：`data/archive/Phishing_Legitimate_full.csv`

### 数据加载优先级

1. Kaggle 数据集（优先）
2. UCI 数据集
3. 合成数据集（如果前两者都不存在）

## 性能指标

使用集成模型在测试集上的典型性能：

- 准确率 (Accuracy): > 95%
- 精确率 (Precision): > 94%
- 召回率 (Recall): > 95%
- F1 分数: > 94%


## 常见问题

### Q: 如何验证数据文件是否正确？

A: 运行 `python verify_data.py` 可以查看数据文件位置和加载测试结果。

### Q: 支持哪些数据文件格式？

A:

- UCI 数据集：支持 CSV 和 ARFF 格式
- Kaggle 数据集：支持 CSV 格式

### Q: 数据文件应该放在哪里？

A: 系统会自动从以下位置查找：

- Kaggle: `data/phishing_kaggle.csv` 或 `data/archive/Phishing_Legitimate_full.csv`
- UCI: `data/phishing_uci.csv` 或 `data/phishing+websites/Training Dataset.arff`

### Q: 训练需要多长时间？

A: 取决于数据集大小和计算机性能，通常需要几分钟到十几分钟。

### Q: 如何选择使用哪个数据集？

A: 系统会优先使用 Kaggle 数据集，如果不存在则使用 UCI 数据集。可以在代码中指定文件路径。
=======
# 2024.6
基于机器学习的钓鱼网站智能检测系统
>>>>>>> e538a5209a6b1e83a175e9e6e20350a01d95e8d9
