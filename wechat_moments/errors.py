"""异常类型。错误消息中绝不包含密钥、口令或帖子正文。"""


class WeChatMomentsError(Exception):
    """本工具所有可预期错误的基类。"""


class ConfigError(WeChatMomentsError):
    """密钥配置读写错误。"""


class AccountNotFoundError(WeChatMomentsError):
    """未找到微信账号数据目录。"""


class KeyMissingError(WeChatMomentsError):
    """缺少某个数据库的密钥。"""


class KeyVerifyError(WeChatMomentsError):
    """密钥 page-1 HMAC 校验失败（密钥错误、盐变化或页面损坏）。"""


class CryptoError(WeChatMomentsError):
    """底层加密/解密原语错误（如找不到可用的 AES 实现、参数非法）。"""


class DecryptError(WeChatMomentsError):
    """数据库解密失败。"""


class CaptureError(WeChatMomentsError):
    """密钥捕获流程失败。"""


class ScanError(WeChatMomentsError):
    """朋友圈扫描/解析失败。"""


class NoPostsError(ScanError):
    """扫描成功但没有找到可导出的朋友圈。"""
