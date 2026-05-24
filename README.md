# NTFS $MFT 取证分析工具

从 NTFS 文件系统的 `$MFT` (Master File Table) 中提取文件元数据并进行取证分析。程序只使用 Python 标准库，便于在不同环境中直接运行。

## 这是什么

NTFS 文件系统中，每个文件和目录在 `$MFT` 文件中占有一条 1024 字节的记录。本工具解析这些二进制记录，提取文件名、时间戳、文件大小、删除状态等关键信息，并在此基础上提供取证分析功能。

工具自动处理 MFT 的 Update Sequence Array (USA) 修复：每条记录的每个 512 字节扇区末尾 2 字节会被 NTFS 替换为序列号以检测损坏，原始值保存在 USA 中，工具在解析前将其还原。

## 核心功能

**二进制解析**：提取三类关键 NTFS 属性。

- `$STANDARD_INFORMATION` (SI, 0x10)：文件的四组核心时间戳（创建、修改、MFT修改、访问），以及 USN 日志序号。SI 时间戳可由用户态程序修改，是取证人最需要警惕的字段。
- `$FILE_NAME` (FN, 0x30)：文件名（UTF-16LE 编码）和另一组独立的时间戳。一个文件可拥有多个 $FILE_NAME 属性，例如 Win32 长文件名和 DOS 8.3 短文件名。FN 时间戳由 NTFS 内核驱动维护，较难被伪造。
- `$DATA` (0x80)：文件数据属性。驻留模式下内容直接存储在 MFT 记录中（小文件），非驻留模式下解析数据运行链，报告片段数、起始 LCN 和总簇数。

**路径重建**：通过每个文件的 `parent_mft` 引用递归追溯至根目录（记录号 5），重建完整的目录树路径。自动处理以下异常：父目录已被删除的孤立文件标记为 `\<孤立>\`；自引用或引用为 0 的元数据文件置于根层级；递归深度过大时截断保护。

**反取证检测**：SI 与 FN 时间戳比对。Timestomping 是攻击者在入侵后修改文件时间戳以隐藏痕迹的常见手法。由于 SI 时间戳可用用户态工具修改而 FN 时间戳由内核维护，两者显著不一致是该行为的重要指标。工具默认以 2 秒差异为阈值，自动标注可疑记录并输出详细差异。

**文件类型分类**：根据文件扩展名自动归类到八个类别：文档（.docx/.xlsx/.pdf/.txt 等）、图片（.jpg/.png/.gif 等）、可执行（.exe/.dll/.sys 等）、压缩包（.zip/.rar/.7z 等）、数据库（.db/.sqlite/.mdb 等）、系统文件（.log/.ini/.evtx 等）、邮件（.pst/.eml/.msg 等）、代码（.py/.js/.java 等）。无扩展名或未匹配的归入"其他"。目录标记为"目录"类别。

**HTML 取证报告**：自包含的 HTML 报告，无需任何外部 CSS/JS 资源。包含五个部分：
1. 摘要统计卡片（记录总数 / 使用中 / 已删除 / 可疑时间戳数 / 文件总大小）；
2. 按文件类型分类的统计表；
3. 完整文件清单表格（已删除文件红色高亮，目录蓝色高亮）；
4. Timestomp 检测告警面板（列出每条可疑记录的具体时间差异）；
5. 活动时间线视图（按 SI 创建时间降序排列，每条含时间戳、类别标签、文件名和大小，最多显示 200 条）。

**增强功能**：作业要求中列出的增强项均已实现。
- 日志记录：通过 `--log-level` 控制输出级别（DEBUG/INFO/WARNING/ERROR），`--log-file` 可将日志写入文件。日志含时间戳、模块名和详细信息。
- 进度条显示：处理超过 100 条记录时，在 stderr 显示文本进度条（`\r` 原位刷新），含百分比、已处理/总数、每秒记录数和预估剩余时间。小文件不显示，避免刷屏。
- 批量处理：支持一次传入多个 MFT 文件或使用通配符（如 `*.mft`），工具依次处理并自动合并结果输出。
- 结果导出：支持四种输出格式。table 为终端对齐表格（自适应列布局，有/无路径模式自动切换），json 为结构化 JSON，csv 含 UTF-8 BOM 兼容 Excel，html 为自包含取证报告。

## 运行环境

- Python 3.8 或更高版本（开发测试环境为 3.12）
- 无需安装第三方包，依赖标准库（struct, argparse, json, csv, logging, unittest 等）
- 操作系统无关：Linux、macOS、Windows 均可运行

## 快速开始

```bash
# 基础表格输出：显示所有文件的 Rec#、状态、类型、名称、大小、分类、SI 创建时间
python -m src.main 示例数据/sample.mft

# 仅查看已删除文件，同时显示完整路径
python -m src.main 示例数据/sample.mft --deleted-only --show-path

# 检测反取证行为：SI/FN 时间戳篡改（timestomping）
python -m src.main 示例数据/sample.mft --detect-timestomp

# 生成 HTML 取证报告
python -m src.main 示例数据/sample.mft --show-path --detect-timestomp -f html -o report.html

# 真实硬盘 MFT 记录很多时，限制 HTML 文件清单行数
python -m src.main mft.dump --show-path --detect-timestomp -f html -o report.html --html-max-rows 5000

# 按文件名关键词搜索：搜索含 "password" 或 "机密" 的文件
python -m src.main 示例数据/sample.mft --search "password"
python -m src.main 示例数据/sample.mft --search "机密"

# JSON 结构化导出：含路径、分类、$DATA 属性信息
python -m src.main 示例数据/sample.mft --show-path -f json -o result.json

# CSV 导出：带 UTF-8 BOM，Excel/WPS 可直接打开
python -m src.main 示例数据/sample.mft -f csv -o result.csv

# 批量处理：一次分析多个 MFT 文件，合并输出
python -m src.main mft1.bin mft2.bin mft3.bin -f json -o merged.json

# 调试模式：查看记录大小提示和详细日志
python -m src.main 示例数据/sample.mft --log-level DEBUG

# 十六进制 dump：查看指定记录号的原始 MFT 记录字节
python -m src.main 示例数据/sample.mft --dump-record 0
```

## 命令行参数

**位置参数：** `mft_files`：必需，一个或多个 `$MFT` 文件路径。支持 shell 通配符（如 `data/*.mft`）。

**基础选项：**
- `-r N` / `--rec-size N`：MFT 记录大小（字节）。默认 1024，某些 NTFS 卷使用 4096。工具在默认值下会检测文件大小是否可被 4096 整除并给出提示。
- `-f FMT` / `--format FMT`：输出格式，可选值：`table`（终端表格）、`json`（JSON 数组）、`csv`（CSV 含 BOM）、`html`（自包含取证报告）。默认 `table`。
- `-o PATH` / `--output PATH`：将结果写入指定文件，不指定则输出到 stdout。

**过滤选项：**
- `--deleted-only`：仅显示已删除记录（`in_use` 为 false）
- `--active-only`：仅显示使用中记录
- `--files-only`：仅显示文件，排除目录
- `--dirs-only`：仅显示目录
- `--min-size N`：仅显示文件大小 >= N 字节的记录
- `--search KEYWORD`：按文件名关键词搜索（不区分大小写，匹配所有 `$FILE_NAME` 属性）

**取证分析选项：**
- `--show-path`：启用递归路径重建。无此选项时表格输出为紧凑模式（显示 SI 创建时间而非路径），JSON/CSV/HTML 输出总是包含路径。
- `--detect-timestomp`：启用 SI/FN 时间戳比对，在统计摘要中列出可疑记录及具体差异（阈值 2 秒）。

**输出控制选项：**
- `--log-level LEVEL`：设置日志级别：DEBUG、INFO（含文件大小、记录数、耗时）、WARNING（默认）、ERROR（仅错误）。
- `--log-file PATH`：将日志同时写入文件。
- `--no-stat`：抑制终端统计摘要输出（JSON/CSV 管道时有用）。
- `--dump-record N`：不进行正常解析，而是以十六进制和 ASCII 对照形式输出指定记录号的原始 1024 字节。调试用。
- `--html-max-rows N`：HTML 文件清单最多写入多少条记录。默认 5000，设为 0 表示不限制。真实硬盘 MFT 不建议取消限制。
- `--timeline-limit N`：HTML 时间线最多写入多少条记录。默认 200。

## 时间戳说明

NTFS 每条文件记录包含 **两组独立的时间戳**，这是取证分析的关键入口。

第一组来自 `$STANDARD_INFORMATION` (SI) 属性。操作系统在修改文件内容时更新这些时间戳，但它们可由用户态程序（如经典的 timestomp.exe 工具）任意修改。输出字段为 `si_created`、`si_modified`、`si_mft_modified`、`si_accessed`。

第二组来自 `$FILE_NAME` (FN) 属性。这些时间戳由 NTFS 内核驱动维护，在没有内核级访问权限的情况下难以伪造。输出字段为 `fn_created`、`fn_modified`、`fn_mft_modified`、`fn_accessed`。

取证结论：若 SI 时间戳与 FN 时间戳显著不一致，强烈提示文件时间被篡改。使用 `--detect-timestomp` 可自动执行此检查，阈值默认为 2 秒差异（可覆盖同一秒内的合法微小偏差）。常见场景：攻击者上传恶意文件后将 SI 修改时间改为系统安装日期以混入正常文件，但 FN 时间戳仍保留实际的上传时间。

## 典型取证工作流

下面是一个完整的分析流程示例，从原始镜像到最终报告。

```bash
# 步骤 1：从磁盘镜像中提取 $MFT
# 使用 FTK Imager 图形界面导出，或使用 Sleuth Kit 命令行：
# icat -o 2048 disk.raw 0 > mft.dump

# 步骤 2：初次浏览，快速了解文件分布
python -m src.main mft.dump

# 步骤 3：聚焦已删除文件，查看路径以判断归属
python -m src.main mft.dump --deleted-only --show-path

# 步骤 4：检测反取证行为
python -m src.main mft.dump --detect-timestomp --show-path

# 步骤 5：关键词搜索，定位敏感文件
python -m src.main mft.dump --search "密码"
python -m src.main mft.dump --search "机密"
python -m src.main mft.dump --search "合同"

# 步骤 6：搜索大于 10MB 的可疑大文件
python -m src.main mft.dump --min-size 10485760 --show-path

# 步骤 7：生成最终取证报告交付
python -m src.main mft.dump --show-path --detect-timestomp -f html -o 取证报告.html
```

## 使用截图
`--deleted-only` 能筛选出已删除文件
![alt text](assets/image-2.png)

`--min-size` 能正确筛出大小大于某个指定值的文件
![alt text](assets/image-6.png)

`--detect-timestomp` 可以成功检测出反取证痕迹
![alt text](assets/image.png)

`-f csv -o result.csv` 正确将结果导出到csv文件中，并保留提取出的完整信息
![alt text](assets/simple_csv.png)

`-f html -o report.html`参数生成的报告截图如下，内容清晰简洁，重点突出，功能齐全。
![alt text](assets/image-1.png)

能够批量处理多个`$MFT`文件
![alt text](assets/image-3.png)

对于GB级别的`$MFT`文件，能够显示解析进度条，且解析速度达到了 51671 rec/s，能够解析真实场景下的常用磁盘数据。
![simple](assets/进度.png)

同时通过`--dump-record`和`--log-level DEBUG`支持调试功能
`--dump-record` 打印指定MFT项的原始十六进制数据，方便取证专家进行调试分析原因
![alt text](assets/image-4.png)
`--log-level DEBUG`会打印更多的调试信息
![alt text](assets/image-5.png)

## 如何获取 $MFT 文件

**FTK Imager：** 加载磁盘镜像或物理磁盘，在文件系统树中找到 `[root]\$MFT`，右键选择 Export Files。导出的文件可直接用本工具解析。

**Sleuth Kit（命令行）：** 先通过 `mmls disk.raw` 确定 NTFS 分区的起始扇区偏移（通常为 2048），再执行 `icat -o 2048 disk.raw 0 > mft.dump`。MFT 在 NTFS 中的 inode 号为 0。

**Linux ntfs-3g：** 若已挂载或在 Linux 下直接读取，执行 `ntfscat /dev/sda1 '$MFT' > mft.dump`。

导出的 MFT 文件大小通常为磁盘容量的约 12.5%（NTFS 默认预留），从数 MB 到数 GB 不等。对于百万级记录的大文件，建议使用 `-o` 参数直接输出到文件而非 stdout。

## 项目结构

```
.
│
├── src/
│   ├── main.py          负责 CLI 入口（argparse 参数解析、日志配置、批量处理调度）
│   ├── mft_parser.py    负责 MFT 二进制解析（USA 修复、SI/FN/DATA 属性提取）
│   ├── forensic.py      负责取证分析（路径重建、timestomp 检测、时间线生成、分类统计）
│   ├── output.py        负责格式化输出（展平、JSON、CSV、终端表格、HTML 报告）
│   └── utils.py         工具函数（NTFS 时间戳转换、可读大小、文件扩展名分类）
│
├── tests/
│   ├── test_utils.py    工具函数测试（时间戳、大小、分类）
│   ├── test_parser.py   解析器测试（USA 修复、SI、FN、DATA、记录解析、样本扫描）
│   ├── test_forensic.py 取证分析测试（路径、孤儿、timestomp、时间线、分类统计）
│   └── test_output.py   输出测试（展平、JSON、CSV BOM、HTML 报告）
│
├── 示例数据/
│   ├── generate_sample.py  合成 MFT 样本脚本（含 9 条记录: 正常文件、已删除、长文件名、
│   │                        DOS 短名、timestomp 用例、驻留/非驻留 $DATA，覆盖核心功能）
│   ├── sample.mft          预生成的 102400 字节测试样本
|   │
|   ├── github.mft          从github项目`https://github.com/omerbenamram/mft`下载的示例
|   │
|   └── my_real_physical_driver_small.mft   通过FTK Imager挂载本电脑的真实物理磁盘导出得到，大小为1.1G(太大没有上传，在截图中使用到)
│
├── requirements.txt     依赖清单（空，纯标准库）
└── README.md            本文档
```

模块间调用关系：`main.py` 调用 `mft_parser.py` 解析原始数据，将结果传给 `forensic.py` 进行二次分析，最终由 `output.py` 格式化输出。`utils.py` 被另外三个模块共同引用。

## 运行测试

```bash
# 在项目根目录下执行
python -m unittest discover tests -v

# 预期输出: Ran 57 tests in ... OK
```

57 个测试用例覆盖了主要功能：时间戳双向转换、USA 修复、SI 和 FN 属性字节级解析、驻留与非驻留 $DATA 解析、数据运行链解析、完整 MFT 记录构建与解析、真实 sample.mft 端到端扫描、路径重建（含孤立和自引用边界情况）、timestomp 检测（含阈值精度测试）、时间线排序、文件分类统计、展平函数、JSON/CSV/HTML 输出格式检查。

## 已知局限
为了项目的透明性，这里给出已知的局限性：

第一，MFT 记录大小默认为 1024 字节。虽然 NTFS 绝大多数情况下使用此值，但某些格式化选项会产生 4096 字节的记录。工具会自动检测文件大小是否可被 4096 整除并提示用户尝试 `-r 4096`。

第二，当前实现将整个 MFT 文件读入内存再处理。对于超大 MFT 文件（>1 GB，对应约百万条记录），内存占用可能较高。建议在此场景下使用 `-o` 直接输出到文件而非 stdout。生成 HTML 时建议保留默认的 `--html-max-rows 5000`，完整明细另行导出 CSV 或 JSON。

## 取证应用场景

本工具主要面向以下几类 MFT 分析任务。

发现已删除文件：过滤出 `in_use` 为 false 的记录即可获取所有已删除但 MFT 条目尚未被覆盖的文件。配合 `--show-path` 可判断该文件在被删除前所在的目录。

检测反取证行为：`--detect-timestomp` 自动比对 SI 和 FN 时间戳，标注差异超过阈值的记录。这是判断 timestomping 的常见方法之一。

目录树重建：通过 parent_mft 引用链递归构建完整路径，帮助判断文件归属和用户行为模式。例如，多个敏感文件集中在 `\Users\admin\Desktop\工具\` 目录下时，可以进一步关注该目录的操作痕迹。

文件类型分类：快速识别磁盘上的文件类型分布。如果数据库文件、邮件文件或可执行文件数量异常，可作为后续人工分析的重点。

关键词搜索：对文件名进行实时搜索。输入嫌疑人姓名、项目代号、"密码"、"机密"、"合同"等关键词，快速定位相关文件。搜索匹配所有 `$FILE_NAME` 属性，因此 DOS 短名和 Win32 长名都会被检索到。

配合其他取证工件：结合 `$LogFile`（记录文件系统操作日志）和 `$UsnJrnl`（记录文件变更的 USN 日志），可以进一步完善文件操作时间线。
