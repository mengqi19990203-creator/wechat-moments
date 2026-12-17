# wechat-moments

一个把你自己微信里发过的朋友圈导出到本地的小工具，带 macOS / Windows 桌面 App，也有命令行。

微信电脑版会在本机缓存加载过的朋友圈。这个工具把「我的朋友圈」从本地缓存里整理出来，生成 JSON 数据、可离线浏览的网页，以及图片和视频文件。桌面 App 打开后会自动扫描，并直接显示存档。

只处理自己的账号，只读本机数据，不会修改微信原文件。

## 功能

桌面 App：

- 按时间线浏览自己发过的朋友圈，按年份分组，显示正文、定位、链接卡片、图片、视频、点赞和评论。
- 图片在应用内预览，视频调用系统播放器。
- 显示从本地残留中恢复出的已删除朋友圈互动记录。
- 可以打开离线网页、打开导出目录；设置页支持重新扫码更新密钥、导入已有密钥 JSON。

导出目录里包含：

- `timeline.json`：朋友圈的结构化数据。
- `index.html`：单文件离线网页，样式内联、无外链，直接双击就能用浏览器打开。
- `media/`：从微信缓存中匹配并解密出的图片和视频。

平台情况：

- macOS：在微信 4.2.1（270627）上验证过，支持自动打开「我的朋友圈」并滚动加载历史。
- Windows：数据目录、CNG 解密、内存取密钥、导出和 App 界面都已实现，但只在模拟测试里跑过，还没在真实 Windows 微信上完整验证。

## 朋友圈数据是怎么找回来的

微信不会把云端全部历史朋友圈同步到电脑上。只有你在微信里打开过、往下滚动加载过的内容，才会写进本机的 `sns.db`。所以工具能找到多少，取决于本机微信缓存了多少。

### 1. 数据库和密钥

朋友圈时间线存在微信账号目录的 `db_storage/sns/sns.db`，是 SQLCipher 4 加密的。

- macOS 的做法是把官方微信复制一份作为「影子微信」，用 LLDB 在密钥派生函数 `CCKeyDerivationPBKDF` 下断点。扫码登录时截获 32 字节主口令，再离线派生出每个数据库的密钥。
- Windows 则只读扫描运行中的微信进程内存，按格式找候选密钥，再用数据库第 1 页的 HMAC 校验是否正确。

密钥只保存在本机（权限 0600），不会打印到日志里。

### 2. 解析时间线

工具先把 `sns.db` 和 `-wal` 复制成临时快照再解密，不会碰原文件。时间线表 `SnsTimeLine` 的 `content` 字段可能是 zstd 压缩、hex 或 base64，解码后是 XML 格式的 `TimelineObject`。正文、时间、定位、链接、媒体列表都从这里解析，再合并 `SnsMessage_tmp3` 里的点赞和评论。

### 3. 图片和视频

微信的图片缓存是 `.dat` 文件。V2 格式由 AES-128-ECB 加密段、明文段和 XOR 尾段组成，需要单独的图片密钥；旧格式则是整文件 XOR 或明文。工具按时间、尺寸、文件大小等信息把缓存文件匹配到对应的朋友圈，再解密出来。视频按缓存文件名里的 md5 匹配。

如果本地缓存缺图，命令行可以加 `--fetch-missing`，用朋友圈数据里原来的 `*.qpic.cn` 链接尝试补下图片；默认不联网。

### 4. 已删除的朋友圈

微信服务器没有回收站，已经删除的原文和原图找不回来。本地能恢复的只有数据库里还残留的互动通知：

`SnsMessage_tmp3` 表里如果某条点赞/评论通知的 `feed_id` 已经不在时间线中，同时标记表明这是你本人发的帖子（`is_relative_me=1` 且 `comment_flag` 包含 `131072` 位），它就指向一条你删掉的朋友圈。发布时间可以从 `feed_id`（tid）反推出来，残留的点赞和评论也能列出来，但正文、图片、定位无法恢复。导出时会标成「已删除 · 仅恢复互动」。如果通知也被清掉了，就没有任何残留可找。

## 使用

打包好的 macOS / Windows 安装包在 [Releases](https://github.com/mengqi19990203-creator/wechat-moments/releases)。

### 桌面 App

macOS（需要 Python 3.14 和 Tk；脚本会自动创建 `.build-venv` 并安装 PyInstaller 和 Pillow）：

```bash
bash packaging/build_mac_app.sh
open "dist/我的朋友圈存档.app"
```

Windows（在 Windows 上执行）：

```bat
packaging\build_win.bat
```

生成的 `dist\WeChatMoments.exe` 双击运行。Windows 暂不支持自动滚动微信，需要先在微信「我的朋友圈」里手动滚到最早一条，再点 App 里的「重新生成」。读取进程内存提取密钥时如果权限不足，右键「以管理员身份运行」。

使用前注意：

- 第一次使用、本机还没有密钥时，macOS App 会启动影子微信，需要你在弹出的窗口里点「进入微信」并用手机扫码。影子微信读写的是自己的副本，不会改原微信和真实数据。
- macOS 需要给 App 开两个权限：读取微信数据需要「完全磁盘访问」，自动打开和滚动微信窗口需要「辅助功能」。没有辅助功能权限时，手动在微信里把「我的朋友圈」滚到最早，再点存档页的「重新生成」也可以。
- 仅支持微信 4.x 的目录结构，3.x 不适用。
- 密钥文件（macOS 在 `~/.config/wechat-moments/keys.json`）和导出的朋友圈内容都是本机敏感数据，不要提交或分享。
- 除 `--fetch-missing` 下载缺失图片外，项目没有其他联网请求。

### 命令行

日常使用可以直接开桌面 App；下面的命令主要用于排查和自定义导出：

```bash
# 检查微信目录、缓存和密钥状态
python3 -m wechat_moments doctor

# 没有密钥时：macOS 下通过影子微信重新扫码登录并捕获密钥
python3 -m wechat_moments capture

# 扫描并导出本人的朋友圈
python3 -m wechat_moments scan

# 本地缺图时，额外尝试从朋友圈原来的 CDN 链接补下图片
python3 -m wechat_moments scan --fetch-missing
```

默认导出到 `~/.local/share/wechat-moments/exports/<wxid>/`（Windows 为 `%LOCALAPPDATA%\wechat-moments\exports\<wxid>\`）。已有密钥文件也可以用 `python3 -m wechat_moments import-keys --keys-file <文件>` 导入。

如果 `scan` 提示没有找到本人朋友圈，说明本地 `sns.db` 里还没有你的历史：先在微信「朋友圈 → 我的朋友圈」往下滚动加载，再重新执行。

## 测试和文档

```bash
python3 -m unittest discover -s tests
```

测试全部使用合成的假数据，不会读取真实微信数据。逆向分析的详细记录在 [docs/rea-findings.md](docs/rea-findings.md)。

产品形态参考了 QQ 空间的导出项目 GetQzonehistory；微信数据格式方面参考了公开项目 wxkey、wechat-decrypt 等，代码为独立实现。本项目采用 MIT 许可。
