# SecDoc

<p align="center">
  <strong>多格式敏感信息扫描与脱敏工具</strong>
</p>

<p align="center">
  <a href="#特性">特性</a> •
  <a href="#安装">安装</a> •
  <a href="#快速开始">快速开始</a> •
  <a href="#支持的文件格式">支持的文件格式</a> •
  <a href="#架构说明">架构说明</a> •
  <a href="#参与贡献">参与贡献</a>
</p>

---

## 特性

- **多格式支持** — 支持对纯文本、配置文件（JSON / YAML / TOML / INI / ENV）、源代码以及 Office 文档（DOCX / XLSX / PPTX）进行扫描与脱敏。
- **插件化检测** — 内置手机号、身份证号、银行卡号、API 密钥、密码、JWT Token、URL 等多种识别插件，可轻松扩展。
- **结构化字段感知** — 针对 `password=xxx`、`API_KEY=xxx`、`"jwt_secret": "xxx"` 等键值对场景，会对整个值进行脱敏，而非仅遮挡局部子串。
- **Presidio 集成** — 将 [Microsoft Presidio](https://microsoft.github.io/presidio/) 内置识别器与自定义插件桥接，实现全面覆盖。
- **多种脱敏策略** — 支持 `mask`（掩码）、`full`（全遮挡）、`partial`（部分保留）、`hash`（哈希摘要）、`replace`（替换占位）。
- **美观的 CLI 输出** — 基于 Rich 的终端表格与详细的 JSON / 文本报告。
- **零配置开箱即用** — 默认参数即可工作，同时保留充分的自定义空间。

## 安装

### 环境要求

- Python 3.10+

### 从源码安装

```bash
git clone https://github.com/Jasper-Wynn/sec_doc.git
cd sec_doc
pip install -r requirements.txt
```

## NLP 模型管理（可选但推荐）

SecDoc **无需 spaCy 模型即可运行**，但检测 **人名（PERSON）** 和 **地点（LOCATION）** 等实体需要模型支持。

### 默认模型

| 属性 | 值 |
|-----------|-------|
| 名称 | `en_core_web_sm` |
| 大小 | ~15 MB |
| 来源 | [Explosion](https://explosion.ai) |
| 模型中心 | https://spacy.io/models/en |
| 许可证 | MIT |
| 管道组件 | tok2vec, tagger, parser, attribute_ruler, lemmatizer, **ner** |
| 提供实体 | PERSON, ORG, GPE（地点）, DATE_TIME, MONEY, PRODUCT 等 |

### 模型存储位置

模型数据存放在项目根目录的 **`models/`** 文件夹中：

```
sec_doc/
├── models/
│   └── en_core_web_sm/      ← 模型数据存放于此
├── scanner/
├── plugins/
└── ...
```

### 自动下载

首次运行时如果模型缺失，SecDoc 会通过 spaCy CLI **自动下载** 并将数据复制到 `models/` 目录，无需手动操作。

如果你想手动安装：

```bash
python -m spacy download en_core_web_sm
```

### 切换模型

打开 `scanner/model_manager.py`，修改 `DEFAULT_SPACY_MODEL`：

```python
DEFAULT_SPACY_MODEL = "en_core_web_md"   # ~40 MB，准确率更高
# 或
DEFAULT_SPACY_MODEL = "en_core_web_lg"   # ~400 MB，准确率最高
```

| 模型 | 大小 | 准确率 | 速度 |
|-------|------|----------|-------|
| `en_core_web_sm` | ~15 MB | 良好 | 最快 |
| `en_core_web_md` | ~40 MB | 更高 | 快 |
| `en_core_web_lg` | ~400 MB | 最高 | 较慢 |

修改后删除旧的 `models/` 目录，下次运行时会自动下载新模型。

## 快速开始

### 扫描（预览模式，不修改文件）

```bash
python main.py scan tests/fixtures -r -v
```

### 脱敏

```bash
python main.py redact tests/fixtures -o ./redacted -r -s mask -v
```

### 常用选项

| 选项 | 说明 |
|------|------|
| `-o, --output-dir` | 脱敏后文件与报告的输出目录 |
| `-s, --strategy` | 脱敏策略：`mask`（默认）、`full`、`partial`、`hash` |
| `-r, --recursive` | 递归扫描子目录 |
| `-v, --verbose` | 显示每个文件的处理进度 |
| `--report-format` | 报告格式：`json`（默认）或 `text` |

## 支持的文件格式

| 类别 | 扩展名 |
|------|--------|
| 纯文本 | `.txt`、`.md`、`.log`、`.csv` |
| 配置文件 | `.json`、`.yaml`、`.yml`、`.toml`、`.ini`、`.cfg`、`.env` |
| 源代码 | `.py`、`.js`、`.jsx`、`.ts`、`.tsx`、`.java`、`.go`、`.rs`、`.c`、`.cpp`、`.cc`、`.cxx`、`.h`、`.hpp`、`.sh`、`.bash` |
| Office 文档 | `.docx`、`.xlsx`、`.pptx` |

## 脱敏策略说明

- **mask（掩码）** — 保留首尾若干字符，中间用星号替代（如 `abc***xyz`）。
- **full（全遮挡）** — 整个值替换为星号。
- **partial（部分保留）** — 保留前 2 位和后 2 位，其余遮挡。
- **hash（哈希）** — 替换为短 SHA-256 摘要。
- **replace（替换）** — 替换为 `[TYPE_REDACTED]` 占位符。

对于结构化键值字段（如 `password`、`api_key`），无论选择哪种策略，**整个值都会自动执行全遮挡**，避免任何信息泄露。

## 架构说明

```mermaid
flowchart TD
    CLI["cli.py / main.py"]
    Dispatcher["file_dispatcher.py"]
    Handlers["handlers/*"]
    Engine["scanner/presidio_engine.py"]
    Plugins["plugins/*"]
    Reports["report_generator.py"]

    CLI --> Dispatcher
    CLI --> Reports
    Dispatcher --> Handlers
    Handlers --> Engine
    Engine --> Plugins
```

- **CLI 层** — `cli.py` 提供 `scan`（扫描）和 `redact`（脱敏）两个命令。
- **调度层** — `file_dispatcher.py` 根据文件扩展名将文件路由到对应处理器。
- **处理器** — 针对不同格式的解析与脱敏逻辑。
- **引擎层** — `scanner/presidio_engine.py` 协调 Presidio 分析器与自定义插件。
- **插件层** — `plugins/` 目录下存放基于规则的检测插件。

更多细节请参考：

- [docs/architecture.md](docs/architecture.md) — 技术架构文档
- [docs/extension_guide.md](docs/extension_guide.md) — 扩展开发指南
- [docs/testing.md](docs/testing.md) — 测试指南

## 扩展 SecDoc

### 新增插件

在 `plugins/` 目录下新建文件：

```python
import re
from scanner.plugin_interface import DetectorPlugin, rule

@rule(name="my_secret", type="my_secret", description="My secret pattern", priority=50)
class MySecretPlugin(DetectorPlugin):
    _patterns = [re.compile(r'my_[A-Za-z0-9]{16,}')]
```

详细说明请参考 [docs/extension_guide.md](docs/extension_guide.md)。

## 测试

```bash
# 运行全部 fixture 脱敏
python scripts/run_fixture_redact.py

# 运行单元测试
python -m unittest tests.test_redaction_behavior
```

## 参与贡献

欢迎提交 Issue 和 Pull Request！请阅读 [CONTRIBUTING.md](CONTRIBUTING.md) 了解具体规范。

## 许可证

本项目基于 [MIT License](LICENSE) 开源。
