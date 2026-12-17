# REA 逆向分析记录：macOS 微信 4.x 朋友圈本地数据

本文记录构建 `wechat-moments` 时使用 REA（rea-agents 6.8.0，`reverse-engineer-anything` skill）对 macOS 微信客户端与本地数据做的分析、验证结论，以及对应的实现位置。所有结论均来自对**本机已安装的官方客户端**与**本机容器文件布局**的只读观察，以及公开实现（`r266-tech/wxkey`，MIT）的交叉印证；本仓库代码独立实现。

时间：2026-12-17。分析会话对象：`/Applications/WeChat.app/Contents/MacOS/WeChat`。

---

## 1. REA 会话与能力边界

- 通过 `mcp__rea__open_binary` 打开二进制目标，会话被保留并复用于字符串检索、二进制概览与 SQLite 检查；分析结束后调用 `mcp__rea__close_binary` 关闭。
- 本机 REA 未配置 Native 静态提供方（Hopper / Ghidra / IDA 均不可用），因此 REA 能提供的原生证据主要是：
  - `binary_overview` / `inspect_macho` / `list_strings` / `search_strings` 等内置的 Mach-O 元数据与字符串工具；
  - `inspect_sqlite_database`（用于验证 `sns.db` 是否明文可读——结果被拒，说明是加密库）；
  - 公开文档与数据格式的交叉核对。
- 运行期动态调试方面：
  - 官方 App 开启 hardened runtime 且由 `root` 拥有，直接 `lldb` attach 被系统阻止；
  - 因此密钥捕获采用「影子 App + ad-hoc 重签 + LLDB 启动」的路线（见第 4 节），这条路线的实现放在工具自身的 `capture` 子命令与 `pbkdf_probe.py` 中，而不是 REA runtime 工具（REA 的 Frida/GDB 提供方在本机同样不可用）。
- 本次分析未对真实账号数据执行密钥提取或解密；工具用合成数据测试验证（`tests/`），对真实数据的 `capture` / `scan` 由用户自行执行。

---

## 2. 客户端与数据位置

### 2.1 App 元数据

| 项 | 值 |
| --- | --- |
| 版本 | 微信 macOS 4.2.1（`CFBundleVersion` 270627） |
| Bundle ID | `com.tencent.xinWeChat` |
| TeamIdentifier | `5A4RE8SF68` |
| 主可执行文件 | `/Applications/WeChat.app/Contents/MacOS/WeChat` |
| sha256（主可执行文件） | `43b03ed4f9786d5237c2b2ec50fa32bf58ccc0c510b17672b0d42a0feace3842` |
| 保护 | hardened runtime、App Sandbox，`/Applications/WeChat.app` 属主为 root |
| 核心逻辑 | `Contents/Resources/wechat.dylib`（约 274MB），主可执行文件只是薄启动器 |

在 `wechat.dylib` 中可检索到的朋友圈相关字符串（REA `search_strings`）：

- `/cgi-bin/micromsg-bin/mmsnstimeline`（微信朋友圈时间线 CGI，网络接口）
- `SnsDataItem`、`SnsTimeLineRequest`、`SnsTimeLineResponse`（protobuf 模型/请求响应名）
- `SnsTimeLine`、`SnsMessage`、`sns.db`（本地表名与库名）
- 与 SQLCipher 相关的 `CCKeyDerivationPBKDF`、`sqlite3_key` 路径

这些字符串说明：新版 4.x 的微信把朋友圈时间线缓存在本地加密 SQLite（`sns.db`），协议层走 micromsg；要在不联网、不改客户端的前提下导出历史，只能读取本地 `sns.db`，因此需要它的密钥。

### 2.2 容器目录

数据容器位于：

```
~/Library/Containers/com.tencent.xinWeChat/Data/
└── Documents/xwechat_files/<wxid>_<4hex>/
    ├── db_storage/
    │   ├── sns/sns.db            # 朋友圈时间线（加密）
    │   ├── contact/contact.db    # 联系人（加密）
    │   └── ...                   # 共约 20 个 .db
    ├── cache/<YYYY-MM>/Sns/Img/<2hex>/<30hex>      # 图片缓存（明文或 .dat 加密）
    ├── cache/<YYYY-MM>/Sns/Video/<2hex>/<md5>.mp4  # 视频缓存（伴随 .jpg 封面、.tmp）
    ├── msg/  (约 1.1G)
    ├── business/ (约 332M)
    ├── resource/ config/ apm_record/ temp/
```

（以上目录名与规模是对本机容器布局的只读观察；不同账号/版本可能略有差异。）

- `db_storage` 下的数据库均为 SQLCipher 4 加密；用 REA 的 `inspect_sqlite_database` 直接检查 `sns.db` 被拒绝（文件头不是明文 `SQLite format 3\0`）。
- 每个数据库使用**独立 salt**（文件前 16 字节），因此同一账号每个库的 `enc_key` 不同，但都由同一个 32 字节主口令（账号登录后由 `CCKeyDerivationPBKDF` 派生/校验）经 PBKDF2 派生。
- 缓存目录 `cache/<YYYY-MM>/Sns/Img` 在测试机上约有 3398 个文件，`Video` 约 169 个文件——图片远多于视频；缓存文件名是 2 位十六进制目录 + 30 位十六进制文件名（无扩展名）。

账号目录名形如 `wxid_xxx_abcd`（wxid + 4 位 hex 后缀），工具用正则 `^(wxid_[A-Za-z0-9]+)_[0-9a-fA-F]{4}$` 识别，并结合 `login_wxids` 做交叉匹配（`wechat_moments/paths.py`）。

---

## 3. SQLCipher 4 数据库格式与 WAL

`wechat_moments/crypto.py` 的实现参数（经合成数据测试与公开实现交叉验证）：

| 参数 | 值 |
| --- | --- |
| 加密算法 | AES-256-CBC |
| 消息认证 | HMAC-SHA512（每页末尾 64 字节） |
| KDF | PBKDF2-HMAC-SHA512，256,000 轮，输出 32 字节 `enc_key` |
| 页大小 | 4096 |
| 保留区 | 80 字节 = IV(16) + HMAC(64) |
| 数据库 salt | 第 1 页前 16 字节（每个 DB 独立） |

密钥派生：

```
enc_key = PBKDF2-HMAC-SHA512(master_password, salt, 256000, 32)
mac_key = PBKDF2-HMAC-SHA512(enc_key, salt XOR 0x3a 逐字节, 2, 32)
```

页面布局：

- 第 1 页：`page[0:16]` 为 salt（明文存储）；`page[16:4016]` 为 4000 字节密文；`page[4016:4032]` 为 IV；`page[4032:4096]` 为 HMAC。解密后明文页为 `SQLite header (16 字节) || 解密出的 4000 字节 || 80 字节零`。HMAC 输入为 `page[16:4032] || pack("<I", 1)`。
- 其它页：`page[0:4016]` 为密文（4096 字节明文），`page[4016:4032]` 为 IV，`page[4032:4096]` 为 HMAC。HMAC 输入为 `page[0:4032] || pack("<I", pgno)`（pgno 小端）。解密后为 4096 字节明文 + 80 字节零。
- 每页解密前都校验 HMAC（`hmac.compare_digest`），任何一页不匹配都会抛错，避免把损坏/并发写入中的页面当成有效数据。
- `verify_page1(enc_key, page1)` 仅用第 1 页 HMAC 快速判断密钥是否有效，`doctor` 与 `import-keys` 使用它做校验，无需解密整库。

### WAL（`sns.db-wal`）

微信使用 SQLite WAL 模式并把它也加密了。`crypto.py` 对 WAL 做了兼容回放：

- WAL 头 32 字节大端：`magic(0x377f0682 或 0x377f0683), version, page_size, checkpoint_seq, salt1, salt2, cksum1, cksum2`；`salt1 == salt2 == 0` 视为预分配空 WAL 直接忽略。
- 每帧：24 字节帧头（`pgno, db_size_after_commit, salt1, salt2, cksum1, cksum2`）+ 4096 字节页。
- 逐帧读取，遇到 `pgno == 0`、帧 salt 与 WAL 头不一致、或该帧页 HMAC 校验失败则停止（后续帧属于旧周期或未写入区域）。
- 只应用提交帧（`db_size_after_commit != 0`）及其之前的所有帧：把对应页号替换进主库页列表，若提交帧要求更大页数则补零页，若更小则截断到 `commit_size`。
- WAL 中的第 1 页存在两种编码：带 16 字节 salt 前缀（与主库 page 1 相同）或不带前缀；两种布局都尝试并用 HMAC 消歧（先试带前缀，再试不带前缀）。
- 回放完成后重新校验解密后的第 1 页头（`SQLite format 3\0`、页大小、保留区字节数 80）。
- 实现不校验 WAL 帧的累加校验和（cksum）；以页 HMAC 作为完整性依据，并在异常时给出 warnings。
- 工具未指定 `wal_path` 时会自动探测 `db_path + "-wal"`。`scan` 会把主库与 `-wal` 一起快照到临时目录再解密，以免微信并发写入造成不一致。

---

## 4. 密钥捕获（`capture`）

官方微信受 hardened runtime 保护，LLDB 无法直接 attach。`capture` 采用与公开 wxkey 思路一致的影子方案（本仓库独立实现，见 `wechat_moments/capture.py` 与 `wechat_moments/pbkdf_probe.py`）：

1. 退出正在运行的官方微信（结束后重新 `open` 原 App）。
2. 用 `/bin/cp -cR`（APFS clone，失败回退 `-R`）复制 `/Applications/WeChat.app` 到 `~/.local/share/wechat-moments/shadow/WeChat-shadow.app`，对其做 ad-hoc `codesign -s - --force --deep`（不修改官方 App，不需要 sudo）。

   > 实测踩坑（1 次失败运行）：影子目录最初放在 `~/Library/Application Support/wechat-moments`，影子微信登录后把数据写到了 `~/Library/Containers/wechat-moments/WeChat-shadow-home/...`（containermanagerd 按目录名建了容器），读不到克隆 home 里带真实 salt 的 DB，探针匹配 0 个 salt。改为 `~/.local/share/wechat-moments/shadow` 后直接启动验证：影子进程的 `HOME`/`CFFIXED_USER_HOME` 均为完整影子 home（LLDB 的 `SetEnvironmentEntries` 可以正确传递含空格的路径，不是截断问题），写入落在 `影子home/Library/Containers/com.tencent.xinWeChat/Data/Documents/...`，且不再创建 `~/Library/Containers/wechat-moments`。`capture` 现在会在退出微信前拒绝位于 `~/Library` 下的影子目录。
3. 克隆真实容器 `Data` 到影子 home（`WECHAT_MOMENTS_SHADOW_DIR/WeChat-shadow-home`），跳过 `Library/Caches` 与账号下的 `cache/msg/temp/log`（明显减少体积，同时避免影子进程碰真实数据）；Group Container 也克隆过去；并在影子 home 下建 `Documents -> Library/Containers/com.tencent.xinWeChat/Data/Documents` 软链接，让 `$HOME/Documents` 与容器路径看到同一份克隆数据。
4. 用系统 Python（`/usr/bin/python3`，带 LLDB 的 Python 模块）运行 `pbkdf_probe.py`，它通过 LLDB 启动影子微信（环境变量 `HOME` / `CFFIXED_USER_HOME` 指向影子 home），在 `CCKeyDerivationPBKDF` 下断点。
5. 启动后提示用户在影子微信窗口点击「进入微信」并在手机上确认登录；脚本按架构读取调用参数：
   - arm64：`x1..x6`（password, passwordLen, salt, saltLen, algorithm, rounds）
   - x86_64：System V 寄存器 `rdi, rsi, rdx, rcx, r8, r9`
   当 `rounds == 256000` 且 password 长度为 32 时，把 32 字节口令写入结果 JSON（0600），并按本机 `db_storage` 下所有 `.db` 的第 1 页 salt 做离线校验（派生 `enc_key` 后 `verify_page1`），只保留能解开至少一个本地库的口令。
6. 探针用调试器的 `process.Kill()` 结束影子进程（不用 `killall` 误伤官方微信），并核对 `ps` / `lsappinfo` 清理残留的影子进程与 LaunchServices 记录。
7. 删除影子 App / 影子 home（`--keep-shadow` 可保留），重新打开原版微信，把校验通过的 `enc_key` 导入 `keys.json`（不保存主口令本身）。

需要说明的边界：

- 这一步会短暂退出微信并需要重新登录一次，属于对真实微信运行环境的操作；因此 `capture` 不会由 `scan` 自动触发，必须用户显式运行（并先确认操作清单）。
- 影子副本需要额外的磁盘空间（APFS clone 在支持的文件系统上几乎不占空间，但回退 `cp -R` 时会占用完整副本）。
- 不同微信版本的 `CCKeyDerivationPBKDF` 调用约定或登录流程可能变化；失败时探针会输出诊断提示（`diagnose_probe_failure`）。

---

## 5. 朋友圈数据库结构（`sns.db` → `wechat_moments/sns.py`）

### 5.1 时间线表

```sql
SnsTimeLine(tid, user_name, content)
```

- `tid`：时间线条目 ID；`user_name`：发布者 wxid；`content`：朋友圈内容。
- 工具同时兼容可能存在的其他 timeline 表（读取 `sqlite_master` 中名称包含 `SnsTimeLine`/timeline 的表；具体见 `sns.collect_posts`），并统计 `total_rows / parsed_ok / parse_failed / duplicates / own_posts / other_posts`。
- 去重按 `tid`；过滤本人：`TimelineObject/username == me` 或表列 `user_name == me`（默认 `me` 为账号目录对应的 wxid，可用 `--me` 覆盖）；`--all` 时不丢弃好友动态。

### 5.2 `content` 的解码形态

`content` 在库中可能以多种形式存在，`decode_content_blob` 依次尝试：

- 以 zstd 魔数 `28 b5 2f fd` 开头的字节 → `compression.zstd`（Python 3.14+）或 `zstandard` 包解压；解压失败抛 `ScanError`；
- 裸字节若可 UTF-8 解码则当作文本；
- 文本若以 `<` 开头 → 直接作为 XML；
- 十六进制字符串（`[0-9a-fA-F]+` 且偶数长度）→ 解 hex；
- base64 字符串 → 解 base64；
- HTML 实体（`&lt;` 等）→ `html.unescape` 后再判断。

### 5.3 XML 清洗与解析

朋友圈 XML 可能来自他人、格式也不总是合法（老数据常见裸 `&`、`<`、控制字符）。解析前做防御式清洗（`sanitize_pseudo_xml`）：

- 长度上限 200KB（`XML_MAX_LEN`）；
- 含 `<!DOCTYPE` / `<!ENTITY`（忽略大小写）直接拒绝，防 XXE / 实体扩展；
- 剥除 XML 1.0 非法控制字符（`\x00-\x08\x0b\x0c\x0e-\x1f`）；
- 在 CDATA 块之外转义裸 `&`，以及纯文本节点（`content`、`title`、`description`、`nickname`、`contentDesc`、`appname`、`sourceName`、`poiName`、`displayName`、`feeddesc`）内部的裸 `<`/`>`，保留 `<!\[CDATA\[...\]\]>` 块；
- 然后用标准库 `xml.etree.ElementTree` 解析。

解析出的 `TimelineObject` 结构（`parse_timeline_xml`）：

| 字段/路径 | 含义 |
| --- | --- |
| `TimelineObject`（根元素或 `.//TimelineObject`） | 一条朋友圈 |
| `id` | 朋友圈 id（通常即 `tid`） |
| `username` | 发布者 wxid |
| `createTime` | Unix 秒 |
| `contentDesc` | 正文文本（`html.unescape` 处理） |
| `private` | 私密标记（`1` 时导出为私密） |
| `.//ContentObject/type` | 内容类型（见下表） |
| `.//LocalExtraInfo/nickname` | 发布者昵称 |
| `.//location[@latitude,@longitude,@poiName]` | 定位 |
| `.//ContentObject/mediaList/media` | 媒体列表：`type`（2=图片，6=视频）、`sub_type`、`videoDuration`、`thumb`（文本 + `key`/`token`）、`url`（文本 + `md5`/`key`/`token`）、`size[@width,@height,@totalSize]`；只取 `ContentObject` 下的媒体，`finderFeed`（视频号）内部的 `mediaList` 属于嵌套内容，不计入帖子媒体 |

`ContentObject/type` 映射（`CONTENT_TYPES`）：

| type | 含义 |
| --- | --- |
| 1 | 图文 |
| 2 | 纯文本 |
| 3 | 链接 |
| 5 | 视频链接 |
| 7 | 图片（纯图，无正文；实测媒体为 `type=2` 图片或 2+6 组合） |
| 15 | 视频 |
| 28 | 短视频 |
| 30 | 音乐 |
| 34 | 笔记 |
| 42 | 音乐分享（`musicShareItem`） |
| 54 | 直播 |

链接卡片从 `ContentObject` 里的 `title`/`description`/`url` 等字段解析（`link`）。

### 5.4 评论与点赞

来源有两处，合并去重后按 `(type, from_username, create_time, content)` 去重：

1. 时间线 XML 内嵌快照：`LocalExtraInfo/like_user_list/user_comment`（点赞）与 `LocalExtraInfo/comment_user_list/user_comment`（评论）。每条 `user_comment` 含 `username`、`nickname`、`content`、`type`（1=赞、2=评论）、`create_time`、`comment_id`、`ref_comment_id`/`ref_username`（回复目标）、`b_deleted`（非 0 为已撤回，跳过）。回复的 `to_username` 取 `ref_username`，`to_nickname` 按 `ref_comment_id` 解析被回复评论的昵称。

```sql
SnsMessage_tmp3(feed_id, create_time, type, from_username, from_nickname,
                to_username, to_nickname, content, del_status)
```

- `type = 1` 为点赞，`type = 2` 为评论；`del_status` 非 0 的已删除条目被过滤（按 `COALESCE(del_status, 0) = 0` 过滤）。
- 真实库中 `feed_id` 常为 INTEGER，而 `tid` 为字符串，读取时统一 `str(feed_id)` 再分组到对应 `tid`。
- 输出时附带 `from_display` / `to_display`（由 `contact.db` 的备注/昵称解析，找不到时退回 `from_nickname` / `to_nickname`）。

### 5.5 联系人显示名

`contact.db` 中执行：

```sql
SELECT username, remark, nick_name FROM contact
```

工具只使用 `remark` 与 `nick_name` 作为显示名（`display_name = remark or nick_name`），不会导出联系人手机号等其他列。本人显示名优先取联系人表里自己 wxid 的备注，其次取自己朋友圈里的 `nickname`，否则退回「我」/「朋友圈」。

---

## 6. 媒体缓存格式与匹配（`wechat_moments/media.py`）

### 6.1 图片缓存（`cache/<YYYY-MM>/Sns/Img/<2hex>/<30hex>`）

文件无扩展名，可能为：

1. **明文** JPEG/PNG/GIF/WebP/TIFF/BMP（先按文件头魔数识别，命中直接复制为对应扩展名）。
2. **V2 加密格式**：文件头 `\x07\x08V2\x08\x07`。
3. **V1 加密格式**：文件头 `\x07\x08V1\x08\x07`。
4. **旧版整文件 XOR**：按已知图片魔数自动探测单字节 XOR key。

V1/V2 文件结构：

```
[6 字节魔数][4 字节 aes_size 小端][4 字节 xor_size 小端][1 字节填充]
[对齐后的 AES-ECB 密文][原始尾部字节][XOR 段]
```

- AES 密文长度按 PKCS#7 对齐：`aes_size % 16 == 0 ? aes_size + 16 : ceil(aes_size/16)*16`；解密后去 PKCS#7 填充。
- `raw_end = len(file) - xor_size`；`[AES 结束 : raw_end]` 为未加密原始字节，`[raw_end : len]` 为 XOR 段（逐字节 `^ xor_key`，默认 key `0x88`）。
- V2 的 AES-128-ECB 密钥是 `image_key`：16 字节 ASCII，等于 `md5(code + wxid)[:16]`（`code` 为图片 CDN 的校验码，来自 wxkey 的公开结论）。V1 使用固定密钥 `cfcd208495d565ef`。
- `aes_size` 为 0 时（没有 AES 段）直接做 XOR / 原始切片。
- 解密后根据 `xor_size >= 2` 校验图片结尾（JPEG `FF D9`、PNG `IEND`）以确认 XOR key 正确；不正确时可尝试其它候选。
- 缺少 `image_key` 时 V2 文件被跳过并计数（`media_v2_locked`），在 `scan` 输出里提示。

### 6.2 视频缓存（`cache/<YYYY-MM>/Sns/Video/<2hex>/`）

- 文件按 `<md5>.mp4`（以及 `.jpg` 封面、`.tmp` 分片）命名。
- 优先取视频扩展名（`.mp4/.mov/.m4v`），`video_by_stem` 避免把封面 `.jpg` 当视频。

### 6.3 媒体匹配策略

- 只对 `ContentObject/type` 对应图片（`media.type == 2` 或空）走图片匹配；视频（`type == 6`）走视频匹配。
- 图片匹配 `build_image_index` 读取缓存文件（mtime、文件大小、解码后的宽高、格式）建立索引；对每条朋友圈：
  - 时间窗口：±72 小时（无候选时退回全量索引）；
  - 尺寸必须一致（宽高都相等；解析不出尺寸的文件不参与精确匹配）；
  - 文件大小在媒体 `totalSize` 的 0.3x–3x 之间；
  - 打分 `(size_diff, time_diff)` 取最小；同一条朋友圈内已用过的缓存文件不重复匹配。
- 视频匹配：先按媒体元数据里的 md5 token（`url_md5`、`url_key`、`thumb_key`、`url`/`thumb_url` 的 basename）与缓存文件名 stem 匹配；否则按时间窗口 + 大小近似回退。
- 匹配不到 → `media_missing_image` / `media_missing_video`；解密失败计入 `media_failed` 并在 `media_errors` 里给出提示。

### 6.4 CDN 原链接回退（`--fetch-missing`）

对本人账号（7 条朋友圈、6 张图片）的实测（2026-12-17）：

- 本地 `cache/*/Sns/Img/` 下的候选文件全部是 V2 格式（无 `image_key` 时全部被跳过）；按文件名（32 位 hex = 2 位目录 + 30 位文件名）与 `url_md5`、`url`/`thumb_url` 路径的 md5 均不相等，因此不能用文件名直接对应朋友圈图片。
- 媒体 XML 里的 `url`（`http://shmmsns.qpic.cn/mmsns/<key>/0`）可直接 GET：2026 年的 4 张（2026-05-01 1 张、2026-10-29 3 张）及各自 `thumb_url` 返回 `200 image/jpeg`，下载图片宽高与 XML `<size width height>` 完全一致（下载字节数约为 XML `totalSize` 的一半）；2021-03-08 的两张 `url`/`thumb_url` 均返回 HTTP 400（链接已失效）。
- 因此 `export_posts(..., fetch_missing=True)` 在本地缓存匹配不到图片时，按 `url` → `thumb_url` 顺序调用 `fetch_remote_image`：只允许 `http/https` 且主机为 `qpic.cn` 或 `*.qpic.cn`（拒绝 `file:`、其它域名、带 userinfo 的 URL，重定向目标重新校验），上限 50MB，返回内容必须匹配图片魔数；错误只记录「CDN 返回 HTTP 400」「CDN 下载失败（网络错误）」等摘要，不含 URL 或密钥。下载成功的条目在 `media_files` 里标记 `source: "cdn"`、`matched: false`；视频不做远端下载。默认关闭（`fetch_missing=False`），不改变原有纯离线行为。

### 6.5 本机真实 V2 图片密钥派生与解密（2026-12-17，用户授权）

- 账号目录名形如 `wxid_..._<4hex>`，后缀 4 位 hex 等于 `md5(str(uin))[:4]`。离线遍历 32 位无符号十进制 `uin`（C + CommonCrypto MD5，多线程约 1 分钟）筛出后缀候选，再以 `image_key = md5(str(uin) + 去掉后缀的 wxid).hexdigest()[:16]` 的 16 字节 ASCII 作为 AES-128 密钥，对本地 V2 缓存文件偏移 `0x0F` 起的首块试解密并匹配图片魔数即可唯一确认。
- 实测本机 `xor_key = uin & 0xFF`，并非固定 `0x88`。派生结果已写入 `~/.config/wechat-moments/keys.json`（0600），未打印或写入仓库。
- 真实 V2 缓存文件在 JPEG EOI（`FF D9`）之后可能还有 24 字节附加段（2021-03 的 6 个缓存文件中有 4 个如此，另 2 个 276×276 文件无尾部）。因此 `decrypt_dat_bytes` 的 XOR 段校验允许 JPEG 最后一个 EOI 后最多 64 字节尾部；错误 XOR key 仍会被拒绝。
- 本机 2021-03-08 朋友圈的 2 张缓存图解密后与 XML 元数据完全一致：`1349×759`（104027 字节）与 `1818×1023`（211266 字节）；同目录另有 267×150 缩略图与 276×276 小图。导出最终为 7 条朋友圈、6 张图片（2 张本地 V2 解密 + 4 张 CDN 回退），HTML 无缺失占位。

### 6.6 已删除本人朋友圈的本地残留恢复（2026-12-17）

用户反馈「很多之前发的朋友圈没能检索到」，并要求删除过的也要能找到（类似 QQ 空间历史说说工具）。核查结果：

- 现有时间线（快照 18815 页，最新一次扫描回放 WAL 129 帧）共 14672 行，本人 7 条；`SnsUserTimeLineBreakFlagV2` 中本人两条记录（2026-05-29 flag=0、2021-03-08 flag=1），flag=1 位于最早一条，表示已加载到本人相册底部。
- 已删除的本人时间线记录不在任何本地可读残留中：`SnsTimeLine` 主库空闲页为 0，原始页中无隐藏的本人 `TimelineObject`；WAL 旧帧中只有现存 2026-10-29 帖；`xwechat_files/Backup/<wxid>` 为空目录；其它能解密/搜索的库与容器非数据库文件均无 `TimelineObject`/`SnsDataItem`；无其它 `sns.db*` 副本，也无 APFS 本地快照；媒体缓存只有 `2021-03`、`2026-10`、`2026-12`，不存在已删除帖（2026-09-09）的月份目录。
- 唯一可恢复来源是 `SnsMessage_tmp3` 通知残留：176 行中有 10 个 `feed_id` 已不在 `SnsTimeLine`。其中 6 个在 `SnsTopItem_1` 有好友作者行，其余 3 个通知为 `is_relative_me=0, comment_flag=0` 或 `is_relative_me=1, comment_flag=0`（回复本人评论，`serialized_ref_buf` 引用本人评论），只有 `feed_id=-3439960192111529401` 的 23 行全部为 `is_relative_me=1, comment_flag=131072`：20 个赞 + 3 条评论，时间为 2026-09-09 18:02 至 2026-09-18 12:35，评论时间 09-09 18:35:36、09-09 20:05:36、09-10 09:16:19。
- tid → 时间公式：把 tid 视为低 64 位无符号整数，`create_time_ms = unsigned >> 23`（低 23 位随机/序号）。对本人 2021-03-08、2026-05-29、2026-09-25、2026-10-29 四条现存帖验证，与 XML `createTime` 偏差 ≤0.7 秒；对已删除帖 `-3439960192111529401` 还原为 2026-09-09 18:00:44.967（本地时间）。
- 结论：腾讯服务器端已删除的朋友圈（正文与图片）没有本地或接口可恢复途径；本工具只能从本机互动通知残留恢复已删除帖的元数据与点赞/评论。`recover_deleted_posts()` 要求 `SnsMessage_*` 同时具备 `is_relative_me`、`comment_flag` 列，过滤 `del_status!=0`、已存在于时间线的 `feed_id`、不满足 `rel=1 & flag&131072` 的记录，输出 `deleted=True`、`recovered_from="notifications"`、`content_type=-1`（名称「已删除 · 仅恢复互动」），`create_time` 由 tid 还原，评论/点赞复用通知表并补联系人显示名。
- 导出与展示：`timeline.json` 的 `stats.recovered_deleted_posts` 记录数量，帖子保留 `deleted`/`recovered_from` 字段；`index.html` 显示红色「已删除 · 仅恢复互动」徽标和说明文字「原文与图片已删除，本条仅由本机残留的点赞/评论通知恢复，原内容无法找回」，不显示缺失媒体占位；页面 meta 标注「含 N 条已删除恢复」。CLI 扫描结果与 JSON 摘要同步输出该计数。
- 最新一次导出：8 条朋友圈（7 条现存 + 1 条已删除恢复）、6 张图片（2 张本地 V2 + 4 张 CDN），0 缺失占位。
- 2026-12-17 实测重新加载：点击朋友圈封面本人头像 → 资料卡 Moments 缩略图进入「我的朋友圈」窗口后，`SnsTimeLine` 行数从 14673 增至 14677（新增均为他人动态，WAL 0 帧），本人仍为 7 条现存 + 1 条已删除恢复。相册窗口仅展示 2026-05-29 与 2021-03-08 两条现存帖（顶部 12-17 为带相机图标的发布入口），滚动到底没有更早内容；本地缓存中另有 5 条本人帖（2026-05-01、2026-09-25、2026-10-29 ×3）不在当前相册视图内，但已从 `SnsTimeLine` 解析并导出（含 4 张 CDN 图片）。

---

## 7. 导出与安全（`wechat_moments/export.py`）

- 输出目录 `media/<post_key>/<idx>.<ext>`（`post_key` 为本地时间 `YYYYMMDDHHMMSS` + `md5(tid)[:6]`，冲突加后缀），文件 0600、目录 0700。
- `timeline.json`：`schema_version=1`，写前去除媒体里的 `key`/`token` 等 CDN 凭据字段与内部 `_post_key` 字段。
- `index.html`：单文件、无外链；年份导航；按时间倒序；`--all` 时显示作者；评论/点赞；已删除恢复帖显示专用徽标与说明；媒体缺失时显示占位；视频用 `<video controls preload="metadata">`（带时长上限）；`<img loading="lazy">`；所有文本 `html.escape`；CSP 见 README。
- 模板中不包含任何脚本（无 `<script>`），离线打开即可。

---

## 8. 测试证据（合成数据）

`tests/_fixtures.py` 中的 `to_reserve80` 把普通 SQLite 文件按 SQLCipher 布局重排（每页明文 4096 字节、末尾 80 字节置零/预留），再由 `encrypt_page` 逐页加密并计算 HMAC，生成与真实微信库等价布局的测试数据库；WAL 帧由 `wal_frame`/`frames_for_pages` 合成，覆盖带/不带 salt 前缀的第 1 页、未提交帧、过期 salt、截断等情况。

各测试模块覆盖点见 README「测试」一节。测试运行命令：

```bash
python3 -m unittest discover -s tests -v
```

（桌面 App 与 Windows 适配加入后共 243 个测试全部通过。）

---

## 9. 桌面 App 与 Windows 适配（2026-12-17）

- 桌面界面在 `wechat_moments/app.py`（Tkinter，纯标准库）：`workflow.py` 封装密钥状态检查（page-1 HMAC）、`scan_account` 解密扫描与导出摘要；`macui.py` 通过 System Events 菜单 + CoreGraphics 鼠标/滚轮事件自动打开「我的朋友圈」并向上滚动（已在本机微信 4.2.1 / 270627 实测坐标：朋友圈窗口逻辑位置 656,215、尺寸 492×678；头像点击 (1130,435)；资料卡 (1152,388,328,328) 中心 (1316,552)；滚动中心 (902,554)、每轮 -30 行 ×16）；失败时抛出 `MacUiError` 回退到手动操作。
- 打包：`packaging/launcher.py` 作为 PyInstaller 入口，`packaging/build_mac_app.sh` 生成 `dist/我的朋友圈存档.app`（arm64、ad-hoc 签名、版本 0.1.0，`packaging/AppIcon.icns` 图标，`pbkdf_probe.py` 作为数据文件放入 `Contents/Frameworks/wechat_moments` 与 `Contents/Resources/wechat_moments`）；`capture._probe_script_path()` 兼容源码与冻结包路径；`packaging/build_win.bat` 生成 `dist\WeChatMoments.exe`（未在 Windows 上实际执行）；`.github/workflows/build-desktop.yml` 提供双平台手动/标签构建。
- Windows 适配（参考公开研究 `328336690/wechat-decrypt`、`ZedeX/weixin-decrypte-script`、`piperTang/chatlog_alpha`；未在真实 Windows 微信上验证）：
  - 路径：`paths.py` 识别 Windows 默认 `%USERPROFILE%\Documents\xwechat_files`（可用 `WECHAT_MOMENTS_XWECHAT_FILES` 覆盖），配置 `%APPDATA%\wechat-moments`，数据 `%LOCALAPPDATA%\wechat-moments`，微信程序 `%ProgramFiles%\Tencent\Weixin\Weixin.exe` 等。
  - 加密：`crypto.py` 在 Windows 通过 `ctypes` 调用系统 CNG `bcrypt.dll`（AES-256 ECB/CBC），保持与 macOS CommonCrypto 相同的页解密逻辑。
  - 密钥：`winmem.py` 用 `tasklist` 定位 `Weixin.exe`/`WeChat.exe`，`VirtualQueryEx` + `ReadProcessMemory` 分块只读扫描进程内存，匹配 `x'<96位hex>'`（64 位 hex enc_key + 32 位 hex salt）或 64 位 hex 候选，逐个用 page-1 HMAC 校验后写入本机 `keys.json`；不对结果或内存原文写日志。`image_key` 不自动捕获，需从密钥 JSON 导入。
  - 界面：Windows 上点击生成先确认后提取密钥，再引导用户在微信里手动打开「我的朋友圈」滚动到最早一条后开始扫描；macOS 的 `capture`（影子微信 + LLDB）在非 Darwin 平台直接报错。
- 验证状态：macOS `.app` 已构建并通过 `--smoke` 启动、`codesign --verify --deep --strict` 校验和 `--version` 检查；打包内 `pbkdf_probe.py` 路径回退有单元测试；完整测试套件 243 项通过（Windows 流程均为模拟/mock 测试）。Windows `.exe` 因开发机为 macOS 未实际构建，需在 Windows 上运行 `packaging\build_win.bat` 或 GitHub Actions 生成。
- 首次以 `.app` 方式（LaunchServices）启动时曾出现界面卡死：macOS TCC 对「访问其他 App 的数据」弹窗会阻塞 `os.scandir` 微信容器目录，而账号发现原先在 `App.__init__` 同步执行。已改为窗口显示后异步发现账号（后台线程 + 队列回调 `_apply_accounts`），并在状态栏/日志提示授权与「完全磁盘访问权限」修复方式；修复后 `open -n -W dist/我的朋友圈存档.app --args --smoke` 约 2 秒正常退出（rc 0）。

---

## 10. 应用内存档页与零点击自动流程（2026-12-17）

- 目标：导出结果直接在 App 内展示，且正常路径下用户无需点击任何按钮（除手机扫码、系统权限弹窗、影子微信欢迎页「进入微信」等无法代操作的一步）。
- 新增 `wechat_moments/viewer.py`：
  - 纯函数（可单测）：`load_timeline`、`archive_title`、`archive_meta`、`group_posts_by_year`、`split_interactions`（`type=="1"` 为赞，其余为评论）、`post_badges`（已删除/仅自己可见/内容类型）、`format_location`、`link_fields`、`media_items`（按 index 合并 `media` 与 `media_files`，解析路径时 `resolve()` + `relative_to()` 拒绝目录穿越，区分 image / video / missing）、`make_thumbnail` / `make_preview`（Pillow `exif_transpose` + `ImageOps.fit`/`thumbnail` + LANCZOS，输出 PNG 字节，动画图取第 0 帧）。
  - `TimelineView(tk.Frame)`：Canvas + Scrollbar 嵌入滚动容器，按年份分组渲染卡片（时间、徽标、正文、链接卡片、媒体网格、定位、点赞、评论、已删除说明）；缩略图在后台线程用 Pillow 生成 PNG 字节，经 `queue.Queue` + `after` 轮询在主线程构造 `tk.PhotoImage(data=base64...)`；点击图片弹出应用内 `Toplevel` 大图预览（Esc/关闭），视频显示「▶ 视频 m:ss」并点击用系统播放器打开；无 Pillow 或文件缺失时显示占位不崩溃；支持窗口 resize 重排 wraplength。
  - 用真实导出目录验证：`HAS_PIL=True`、加载 8 条、6 张图片缩略图全部生成（`jobs left 0 / images 6`）、标题「我的朋友圈 · <昵称>」、meta「2021-03-08 ~ 2026-10-29 · 共 8 条朋友圈 · 含 1 条已删除恢复 · 生成于 …」。
- `app.py` 重构：设置页（原界面）+ 存档页（顶栏标题/统计 + 重新生成/导出文件夹/用浏览器打开/设置与日志 + 横幅 + `TimelineView`）通过 `pack_forget`/`pack` 切换；启动时若已有存档自动进入存档页；`auto_flow_action(state_kind, is_mac, is_win)` 选择自动动作：`no_db→no_db`；mac 密钥有效→`generate`（必要时自动加载），无效/缺失→`capture`；Windows 密钥有效→`scan`，无效→`extract`；其他平台→`generate`/`manual_keys`。账号发现完成后 `after(350, _auto_start)` 自动执行；自动流程中错误以横幅+状态栏+日志显示（`quiet=True`），不弹模态框；`--smoke` 与 `--no-auto` 不触发自动流程。
- 流程简化：macOS 生成不再弹确认框，缺少密钥直接启动影子微信 → 扫码 → 自动捕获 → 自动切回朋友圈滚动 → 扫描导出 → 自动导入存档页；Windows 不再有确认/手动滚动弹窗，自动提取密钥并扫描本机缓存后显示存档（滚动加载仍需手动，因为未在真实 Windows 上验证自动滚动）；不再自动用浏览器打开 `index.html`（保留按钮）。
- 打包：`build_mac_app.sh` / `build_win.bat` 的构建 venv 增加安装 `pillow`，`pyproject.toml` 增加 `[project.optional-dependencies] app = ["Pillow>=10"]`。
- 测试：新增 `tests/test_viewer.py`（25 项：纯函数、目录穿越拒绝、缺失/视频占位、缩略图尺寸）与 `tests/test_app.py::AutoFlowActionTest`（6 项）；完整测试套件共 273 项全部通过。

---

## 11. 媒体误配修复（2026-12-17）

- 现象：导出页里 2026-10-29 15:44 的图片在多条动态（2021-03-08、2026-05-01、2026-10-29 15:44:16/15:44:54）重复出现。
- 根因：
  1. `media._preview_entry` 只解密缓存 `.dat` 的前 4KB AES 段；真实缓存中 `aes_size=1024` 时 JPEG SOF 标记位于后面的 XOR 尾段，索引里宽高解析为 `(0, 0)`。
  2. `match_media` 在缓存条目宽高为 0 时跳过尺寸校验，且缓存 mtime 被微信整体刷新为当前时间导致时间窗为空，退回全量索引后仅凭宽松大小比例（0.3–3.0）就命中；同一张 171350 字节、实际 1080×1920 的缓存图因此被分配给 4 条动态。
  3. `match_media` 每次调用新建 `used_image` 集合，且 `export_posts` 不跨动态共享，使同一缓存文件可被重复使用。
- 修复：
  - `_dat_plain_prefix` 按 `.dat` 布局（AES 段 + raw 段 + XOR 尾段）只读取并解密前缀，`_preview_entry` / `build_image_index` 接收 `xor_key` 并在首段未解析出尺寸时按 4KB → 64KB → 256KB → 1MB 逐步扩大；`export_posts` 把解析后的 `xor_key` 传入索引构建。
  - `match_media` 在动态带明确宽高时拒绝宽高未知的缓存条目；全量回退使用 0.5–2.0 的严格大小比例；`used_image` / `used_video` 支持由调用方跨动态共享，`export_posts` 在整次导出中共享去重。
  - 新增 5 项测试（XOR 尾段尺寸解析、未知尺寸拒绝、回退严格比例、跨动态共享去重、导出不重复复用），完整测试套件 278 项通过。
- 真实导出复验：8 条动态共 6 张图片，2021-03-08 两张从缓存正确解密（1349×759、1818×1023），其余 4 张通过 CDN 下载，尺寸分别与 `sns.db` 元数据一致（1008×910、1080×1080、894×1080、1164×1080），无重复哈希；之前被误配的 1080×1920 图不再出现。
