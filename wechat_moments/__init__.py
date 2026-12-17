"""wechat_moments — 扫描并导出自己微信朋友圈的本地工具（macOS 微信 4.x）。

核心思路：微信 Mac 4.x 把朋友圈时间线缓存在本地 SQLCipher 4 加密的
``db_storage/sns/sns.db`` 中。本工具用本机账号密钥只读解密该数据库（含 WAL），
解析 SnsTimeLine / SnsMessage_tmp3，筛出本人发布的朋友圈，导出 JSON + 离线 HTML，
并尽可能从本地缓存解密配图/视频。
"""

__version__ = "0.1.0"
