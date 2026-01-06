"""
requests.auth
~~~~~~~~~~~~~

This module contains the authentication handlers for Requests.
该模块包含Requests的各类HTTP认证处理器，支持Basic/Proxy/Digest等认证方式
"""

# 导入基础模块
import hashlib  # 哈希算法（MD5/SHA等），用于Digest认证
import os       # 系统操作，用于生成随机数
import re       # 正则表达式，解析认证头
import threading  # 线程本地存储，保证多线程下认证状态隔离
import time     # 时间处理，用于生成cnonce
import warnings # 警告提示，用于弃用特性提醒
from base64 import b64encode  # Base64编码，用于Basic认证

# 导入requests内部模块
from ._internal_utils import to_native_string  # 字符串编码转换，适配不同Python版本
from .compat import basestring, str, urlparse  # 兼容性模块，适配Python2/3
from .cookies import extract_cookies_to_jar    # 提取Cookie到CookieJar
from .utils import parse_dict_header           # 解析字典格式的HTTP头（如WWW-Authenticate）

# 常量：HTTP请求体类型
CONTENT_TYPE_FORM_URLENCODED = "application/x-www-form-urlencoded"  # 表单编码
CONTENT_TYPE_MULTI_PART = "multipart/form-data"  # 多部分表单（文件上传）


def _basic_auth_str(username, password):
    """
    生成HTTP Basic认证的Authorization头字符串
    Basic认证原理：将"用户名:密码"用latin1编码后Base64加密，前缀加"Basic "

    :param username: 用户名
    :param password: 密码
    :return: Basic认证字符串（如 "Basic dXNlcjE6cGFzc3dvcmQ="）
    """

    # 以下代码为兼容旧版本：允许非字符串类型的用户名/密码（3.0.0将移除）
    # 注释说明：该兼容行为虽不规范，但因用户依赖需保留，未来版本会移除
    #    - Lukasa (Requests核心开发者)
    if not isinstance(username, basestring):
        warnings.warn(
            "Non-string usernames will no longer be supported in Requests "
            "3.0.0. Please convert the object you've passed in ({!r}) to "
            "a string or bytes object in the near future to avoid "
            "problems.".format(username),
            category=DeprecationWarning,
        )
        username = str(username)

    if not isinstance(password, basestring):
        warnings.warn(
            "Non-string passwords will no longer be supported in Requests "
            "3.0.0. Please convert the object you've passed in ({!r}) to "
            "a string or bytes object in the near future to avoid "
            "problems.".format(type(password)),
            category=DeprecationWarning,
        )
        password = str(password)
    # -- End Removal -- 兼容代码结束

    # 将用户名/密码转为latin1编码（Basic认证标准要求）
    if isinstance(username, str):
        username = username.encode("latin1")

    if isinstance(password, str):
        password = password.encode("latin1")

    # 拼接"用户名:密码"并Base64编码，生成最终认证字符串
    authstr = "Basic " + to_native_string(
        b64encode(b":".join((username, password))).strip()
    )

    return authstr


class AuthBase:
    """
    所有认证处理器的基类（抽象类）
    自定义认证需继承该类并实现__call__方法
    """

    def __call__(self, r):
        """
        核心方法：修改请求对象（如添加认证头）
        必须由子类实现，否则抛异常

        :param r: Request/PreparedRequest对象
        :raise NotImplementedError: 未实现该方法时抛出
        """
        raise NotImplementedError("Auth hooks must be callable.")


class HTTPBasicAuth(AuthBase):
    """
    HTTP Basic认证处理器
    为请求添加Basic认证的Authorization头
    """

    def __init__(self, username, password):
        """
        初始化Basic认证

        :param username: 用户名
        :param password: 密码
        """
        self.username = username
        self.password = password

    def __eq__(self, other):
        """
        相等性判断：用户名和密码都相同则认为两个认证实例相等

        :param other: 另一个HTTPBasicAuth实例
        :return: bool，是否相等
        """
        return all(
            [
                self.username == getattr(other, "username", None),
                self.password == getattr(other, "password", None),
            ]
        )

    def __ne__(self, other):
        """
        不等性判断：调用__eq__取反

        :param other: 另一个HTTPBasicAuth实例
        :return: bool，是否不相等
        """
        return not self == other

    def __call__(self, r):
        """
        为请求添加Basic认证头

        :param r: Request/PreparedRequest对象
        :return: 修改后的请求对象
        """
        # 生成Basic认证字符串并添加到Authorization头
        r.headers["Authorization"] = _basic_auth_str(self.username, self.password)
        return r


class HTTPProxyAuth(HTTPBasicAuth):
    """
    HTTP代理认证处理器（继承自HTTPBasicAuth）
    为请求添加Proxy-Authorization头，用于代理服务器认证
    """

    def __call__(self, r):
        """
        为请求添加代理认证头

        :param r: Request/PreparedRequest对象
        :return: 修改后的请求对象
        """
        # 生成Basic认证字符串并添加到Proxy-Authorization头（区别于普通Authorization）
        r.headers["Proxy-Authorization"] = _basic_auth_str(self.username, self.password)
        return r


class HTTPDigestAuth(AuthBase):
    """
    HTTP Digest认证处理器（比Basic更安全，不传输明文密码）
    遵循RFC 2617规范，通过哈希算法生成认证响应，避免密码明文传输
    """

    def __init__(self, username, password):
        """
        初始化Digest认证

        :param username: 用户名
        :param password: 密码
        """
        self.username = username
        self.password = password
        # 线程本地存储：保证多线程环境下认证状态隔离（每个线程独立的nonce/count等）
        self._thread_local = threading.local()

    def init_per_thread_state(self):
        """
        初始化每个线程的认证状态（仅初始化一次）
        避免多线程共享状态导致的认证错误
        """
        # 检查是否已初始化，防止重复初始化
        if not hasattr(self._thread_local, "init"):
            self._thread_local.init = True          # 初始化标记
            self._thread_local.last_nonce = ""      # 上一次的nonce（服务器生成的随机数）
            self._thread_local.nonce_count = 0      # nonce计数器（防止重放攻击）
            self._thread_local.chal = {}            # 服务器返回的认证挑战（WWW-Authenticate头解析结果）
            self._thread_local.pos = None           # 请求体指针位置（用于重发请求时重置）
            self._thread_local.num_401_calls = None # 401响应处理次数（防止无限循环）

    def build_digest_header(self, method, url):
        """
        构建Digest认证的Authorization头字符串
        核心逻辑：根据RFC 2617计算响应摘要（response digest）

        :param method: HTTP方法（GET/POST等）
        :param url: 请求URL
        :return: Digest认证字符串（如 "Digest username=xxx, realm=xxx, ..."）
        """
        # 从线程本地存储获取认证挑战参数
        realm = self._thread_local.chal["realm"]          # 认证域（服务器定义）
        nonce = self._thread_local.chal["nonce"]          # 服务器生成的随机数
        qop = self._thread_local.chal.get("qop")          # 保护质量（auth/auth-int）
        algorithm = self._thread_local.chal.get("algorithm")  # 哈希算法（MD5/SHA等）
        opaque = self._thread_local.chal.get("opaque")    # 服务器透传的随机字符串
        hash_utf8 = None  # 选定的哈希函数

        # 处理算法参数：默认MD5，转为大写统一处理
        if algorithm is None:
            _algorithm = "MD5"
        else:
            _algorithm = algorithm.upper()

        # 根据算法选择对应的哈希函数（闭包形式）
        if _algorithm == "MD5" or _algorithm == "MD5-SESS":
            # MD5哈希（最常用）
            def md5_utf8(x):
                if isinstance(x, str):
                    x = x.encode("utf-8")
                return hashlib.md5(x).hexdigest()
            hash_utf8 = md5_utf8
        elif _algorithm == "SHA":
            # SHA1哈希
            def sha_utf8(x):
                if isinstance(x, str):
                    x = x.encode("utf-8")
                return hashlib.sha1(x).hexdigest()
            hash_utf8 = sha_utf8
        elif _algorithm == "SHA-256":
            # SHA256哈希
            def sha256_utf8(x):
                if isinstance(x, str):
                    x = x.encode("utf-8")
                return hashlib.sha256(x).hexdigest()
            hash_utf8 = sha256_utf8
        elif _algorithm == "SHA-512":
            # SHA512哈希
            def sha512_utf8(x):
                if isinstance(x, str):
                    x = x.encode("utf-8")
                return hashlib.sha512(x).hexdigest()
            hash_utf8 = sha512_utf8

        # 定义KD函数（Keyed Digest）：KD(s, d) = H(s:d)
        KD = lambda s, d: hash_utf8(f"{s}:{d}")  # noqa:E731

        # 无可用哈希函数，返回None
        if hash_utf8 is None:
            return None

        # TODO: 实体摘要（entdig）暂未实现（auth-int模式需要）
        entdig = None

        # 解析URL：提取路径（RFC 2616要求request-uri不能为空）
        p_parsed = urlparse(url)
        path = p_parsed.path or "/"  # 路径为空则设为/
        if p_parsed.query:
            path += f"?{p_parsed.query}"  # 拼接查询参数

        # 计算A1和A2（Digest认证核心参数）
        # A1 = 用户名:域:密码（MD5-SESS模式会追加nonce和cnonce）
        A1 = f"{self.username}:{realm}:{self.password}"
        # A2 = HTTP方法:请求路径（auth-int模式会追加实体摘要）
        A2 = f"{method}:{path}"

        # 计算HA1和HA2（哈希后的A1/A2）
        HA1 = hash_utf8(A1)
        HA2 = hash_utf8(A2)

        # 更新nonce计数器：相同nonce则计数+1，否则重置为1（防止重放攻击）
        if nonce == self._thread_local.last_nonce:
            self._thread_local.nonce_count += 1
        else:
            self._thread_local.nonce_count = 1
        # 计数器转为8位十六进制字符串（RFC要求）
        ncvalue = f"{self._thread_local.nonce_count:08x}"

        # 生成客户端随机数（cnonce）：计数器+nonce+时间+随机数 → SHA1 → 取前16位
        s = str(self._thread_local.nonce_count).encode("utf-8")
        s += nonce.encode("utf-8")
        s += time.ctime().encode("utf-8")
        s += os.urandom(8)  # 8字节随机数
        cnonce = hashlib.sha1(s).hexdigest()[:16]

        # MD5-SESS模式：HA1 = H(HA1:nonce:cnonce)
        if _algorithm == "MD5-SESS":
            HA1 = hash_utf8(f"{HA1}:{nonce}:{cnonce}")

        # 计算响应摘要（response digest）
        if not qop:
            # 无qop参数：response = KD(HA1, nonce:HA2)
            respdig = KD(HA1, f"{nonce}:{HA2}")
        elif qop == "auth" or "auth" in qop.split(","):
            # qop=auth（认证）：response = KD(HA1, nonce:nc:cnonce:auth:HA2)
            noncebit = f"{nonce}:{ncvalue}:{cnonce}:auth:{HA2}"
            respdig = KD(HA1, noncebit)
        else:
            # qop=auth-int（认证+完整性）暂未实现
            return None

        # 保存当前nonce，用于下次计数
        self._thread_local.last_nonce = nonce

        # 构建Digest认证头的基础部分
        base = (
            f'username="{self.username}", realm="{realm}", nonce="{nonce}", '
            f'uri="{path}", response="{respdig}"'
        )
        # 追加可选参数
        if opaque:
            base += f', opaque="{opaque}"'
        if algorithm:
            base += f', algorithm="{algorithm}"'
        if entdig:
            base += f', digest="{entdig}"'
        if qop:
            base += f', qop="auth", nc={ncvalue}, cnonce="{cnonce}"'

        # 返回完整的Digest认证字符串
        return f"Digest {base}"

    def handle_redirect(self, r, **kwargs):
        """
        重定向时重置401响应处理次数计数器
        避免重定向后重复处理401导致的无限循环

        :param r: Response对象
        :param kwargs: 额外参数
        """
        if r.is_redirect:
            self._thread_local.num_401_calls = 1

    def handle_401(self, r, **kwargs):
        """
        处理401 Unauthorized响应，添加Digest认证并重发请求
        Digest认证流程：
        1. 首次请求无认证 → 服务器返回401 + WWW-Authenticate头（挑战）
        2. 客户端计算认证响应 → 重发请求 + Authorization头
        3. 服务器验证响应 → 返回200或401

        :param r: 401响应对象
        :param kwargs: 发送请求的额外参数
        :return: 重发后的Response对象（或原响应）
        """
        # 非4xx响应不处理（仅处理401 Unauthorized）
        # 参考：https://github.com/psf/requests/issues/3772
        if not 400 <= r.status_code < 500:
            self._thread_local.num_401_calls = 1
            return r

        # 重置请求体指针：用于重发请求时重新读取请求体
        if self._thread_local.pos is not None:
            r.request.body.seek(self._thread_local.pos)

        # 获取服务器返回的认证挑战头（WWW-Authenticate）
        s_auth = r.headers.get("www-authenticate", "")

        # 检查是否为Digest认证，且401处理次数<2（防止无限循环）
        if "digest" in s_auth.lower() and self._thread_local.num_401_calls < 2:
            self._thread_local.num_401_calls += 1
            # 移除"digest "前缀，解析认证挑战参数（如realm/nonce/qop等）
            pat = re.compile(r"digest ", flags=re.IGNORECASE)
            self._thread_local.chal = parse_dict_header(pat.sub("", s_auth, count=1))

            # 消费响应内容并关闭连接，释放连接池资源（允许重发请求复用连接）
            r.content
            r.close()

            # 复制原始请求，准备重发
            prep = r.request.copy()
            # 提取Cookie到新请求
            extract_cookies_to_jar(prep._cookies, r.request, r.raw)
            prep.prepare_cookies(prep._cookies)

            # 生成Digest认证头并添加到请求
            prep.headers["Authorization"] = self.build_digest_header(
                prep.method, prep.url
            )
            # 重发请求，保留历史响应
            _r = r.connection.send(prep, **kwargs)
            _r.history.append(r)
            _r.request = prep

            return _r

        # 非Digest认证或处理次数超限，返回原响应
        self._thread_local.num_401_calls = 1
        return r

    def __call__(self, r):
        """
        核心方法：为请求注册401/重定向钩子，准备Digest认证

        :param r: Request/PreparedRequest对象
        :return: 修改后的请求对象
        """
        # 初始化线程本地状态
        self.init_per_thread_state()

        # 如果有保存的nonce，直接添加认证头（跳过首次401请求）
        if self._thread_local.last_nonce:
            r.headers["Authorization"] = self.build_digest_header(r.method, r.url)

        # 记录请求体指针位置（用于重发请求时重置）
        try:
            self._thread_local.pos = r.body.tell()
        except AttributeError:
            # 请求体非文件对象（无tell方法），或复用认证实例时重置pos
            self._thread_local.pos = None

        # 注册响应钩子：处理401响应和重定向
        r.register_hook("response", self.handle_401)
        r.register_hook("response", self.handle_redirect)
        # 初始化401处理次数
        self._thread_local.num_401_calls = 1

        return r

    def __eq__(self, other):
        """
        相等性判断：用户名和密码都相同则认为两个Digest认证实例相等

        :param other: 另一个HTTPDigestAuth实例
        :return: bool，是否相等
        """
        return all(
            [
                self.username == getattr(other, "username", None),
                self.password == getattr(other, "password", None),
            ]
        )

    def __ne__(self, other):
        """
        不等性判断：调用__eq__取反

        :param other: 另一个HTTPDigestAuth实例
        :return: bool，是否不相等
        """
        return not self == other