"""
requests.sessions
~~~~~~~~~~~~~~~~~

This module provides a Session object to manage and persist settings across
requests (cookies, auth, proxies).
"""
# 导入系统/基础模块
import os
import sys
import time
from collections import OrderedDict  # 有序字典，保证适配器挂载顺序
from datetime import timedelta       # 时间差计算，用于记录请求耗时

# 导入requests内部模块
from ._internal_utils import to_native_string  # 字符串编码转换，适配不同Python版本
from .adapters import HTTPAdapter              # HTTP/HTTPS传输适配器核心类
from .auth import _basic_auth_str              # 生成Basic Auth认证头的辅助函数
from .compat import Mapping, cookielib, urljoin, urlparse  # 兼容性模块，适配不同Python版本
from .cookies import (  # Cookie相关工具类/函数
    RequestsCookieJar,          # Requests自定义CookieJar，兼容标准库
    cookiejar_from_dict,        # 从字典生成CookieJar
    extract_cookies_to_jar,     # 从响应中提取Cookie到CookieJar
    merge_cookies,              # 合并多个CookieJar
)
from .exceptions import (  # 异常类
    ChunkedEncodingError,   # 分块编码解析错误
    ContentDecodingError,   # 响应内容解码错误
    InvalidSchema,          # 无效的URL协议（如非http/https）
    TooManyRedirects,       # 重定向次数超出限制
)
from .hooks import default_hooks, dispatch_hook  # 钩子系统：默认钩子、钩子调度

# 从models模块导入常量/类，兼容旧版本暴露的接口（noqa: F401 忽略未使用的导入警告）
from .models import (  # noqa: F401
    DEFAULT_REDIRECT_LIMIT,  # 默认最大重定向次数（30次）
    REDIRECT_STATI,           # 触发重定向的状态码集合
    PreparedRequest,          # 预处理请求对象（包含最终发送的所有参数）
    Request,                  # 原始请求对象（未预处理）
)
from .status_codes import codes  # HTTP状态码常量（如codes.ok=200）
from .structures import CaseInsensitiveDict  # 大小写不敏感的字典（用于请求头）
from .utils import (  # noqa: F401 工具函数
    DEFAULT_PORTS,            # 协议默认端口（http=80, https=443）
    default_headers,          # 默认请求头（如User-Agent）
    get_auth_from_url,        # 从URL中提取认证信息（如user:pass@host）
    get_environ_proxies,      # 从环境变量获取代理配置
    get_netrc_auth,           # 从.netrc文件获取认证信息
    requote_uri,              # 重新编码URL，处理特殊字符
    resolve_proxies,          # 解析最终使用的代理配置
    rewind_body,              # 重置请求体指针（用于重定向时重新发送请求）
    should_bypass_proxies,    # 判断是否跳过代理（如本地地址）
    to_key_val_list,          # 将字典转为键值对列表，处理多值参数
)

# 选择更精准的时钟函数：Windows用perf_counter，其他系统用time.time
if sys.platform == "win32":
    preferred_clock = time.perf_counter
else:
    preferred_clock = time.time


def merge_setting(request_setting, session_setting, dict_class=OrderedDict):
    """
    合并请求级和会话级的配置项，优先使用请求级配置
    若配置项是字典类型，则合并两个字典；非字典类型直接返回请求级配置

    :param request_setting: 请求级的配置（如单个request的headers）
    :param session_setting: 会话级的配置（如session的headers）
    :param dict_class: 合并字典时使用的字典类型（默认OrderedDict保证顺序）
    :return: 合并后的配置项
    """
    # 会话级无配置，直接返回请求级配置
    if session_setting is None:
        return request_setting
    # 请求级无配置，返回会话级配置
    if request_setting is None:
        return session_setting
    # 非字典类型（如verify=True/False），直接返回请求级配置
    if not (
        isinstance(session_setting, Mapping) and isinstance(request_setting, Mapping)
    ):
        return request_setting

    # 合并字典：先复制会话级配置，再覆盖请求级配置
    merged_setting = dict_class(to_key_val_list(session_setting))
    merged_setting.update(to_key_val_list(request_setting))

    # 移除值为None的键（避免传递无效配置）
    # 先提取所有None值的键，再遍历删除（避免迭代时修改字典）
    none_keys = [k for (k, v) in merged_setting.items() if v is None]
    for key in none_keys:
        del merged_setting[key]

    return merged_setting


def merge_hooks(request_hooks, session_hooks, dict_class=OrderedDict):
    """
    特殊处理钩子函数的合并（解决response钩子为空列表时覆盖会话钩子的问题）

    :param request_hooks: 请求级钩子
    :param session_hooks: 会话级钩子
    :param dict_class: 合并字典使用的类型
    :return: 合并后的钩子配置
    """
    # 会话钩子为空/response钩子为空列表，返回请求钩子
    if session_hooks is None or session_hooks.get("response") == []:
        return request_hooks
    # 请求钩子为空/response钩子为空列表，返回会话钩子
    if request_hooks is None or request_hooks.get("response") == []:
        return session_hooks
    # 其他情况调用通用配置合并函数
    return merge_setting(request_hooks, session_hooks, dict_class)


class SessionRedirectMixin:
    """
    会话重定向处理混入类（Mixin）
    封装重定向相关的核心逻辑，供Session类继承使用
    """
    def get_redirect_target(self, resp):
        """
        从响应中提取重定向目标URL，无重定向则返回None

        :param resp: Response对象
        :return: 重定向URL（字符串）或None
        """
        # 仅处理重定向响应（is_redirect为True的状态码：301/302/303/307/308）
        if resp.is_redirect:
            location = resp.headers["location"]
            # 修复Python3中HTTP头 latin1 编码导致的UTF8字符错误
            # 先将location转回字节串，再用utf8解码为原生字符串
            location = location.encode("latin1")
            return to_native_string(location, "utf8")
        return None

    def should_strip_auth(self, old_url, new_url):
        """
        判断重定向时是否需要移除Authorization请求头（避免凭证泄露）

        :param old_url: 原请求URL
        :param new_url: 重定向目标URL
        :return: True（移除）/False（保留）
        """
        old_parsed = urlparse(old_url)
        new_parsed = urlparse(new_url)

        # 跨域名重定向，必须移除认证头
        if old_parsed.hostname != new_parsed.hostname:
            return True

        # 特殊兼容：http→https且使用标准端口（80→443），保留认证头
        # 该逻辑不符合RFC 7235，但为了兼容旧版本Requests行为保留
        if (
            old_parsed.scheme == "http"
            and old_parsed.port in (80, None)
            and new_parsed.scheme == "https"
            and new_parsed.port in (443, None)
        ):
            return False

        # 处理端口/协议变化：默认端口（如http80/https443）变化不触发移除
        changed_port = old_parsed.port != new_parsed.port
        changed_scheme = old_parsed.scheme != new_parsed.scheme
        default_port = (DEFAULT_PORTS.get(old_parsed.scheme, None), None)
        if (
            not changed_scheme
            and old_parsed.port in default_port
            and new_parsed.port in default_port
        ):
            return False

        # 标准情况：端口或协议变化，移除认证头
        return changed_port or changed_scheme

    def resolve_redirects(
        self,
        resp,
        req,
        stream=False,
        timeout=None,
        verify=True,
        cert=None,
        proxies=None,
        yield_requests=False,
        **adapter_kwargs,
    ):
        """
        处理请求重定向，生成重定向过程中的Response/Request对象迭代器

        :param resp: 初始Response对象
        :param req: 初始PreparedRequest对象
        :param stream: 是否流式响应
        :param timeout: 超时时间
        :param verify: 是否验证SSL证书
        :param cert: SSL客户端证书
        :param proxies: 代理配置
        :param yield_requests: True则生成Request对象，False生成Response对象
        :param adapter_kwargs: 传递给适配器的额外参数
        :return: 迭代器（Response/Request对象）
        """
        hist = []  # 存储重定向历史（排除初始请求）

        # 获取第一个重定向目标URL
        url = self.get_redirect_target(resp)
        # 保留原URL的fragment（锚点），符合RFC 7231规范
        previous_fragment = urlparse(req.url).fragment

        # 循环处理重定向，直到无重定向目标
        while url:
            # 复制原始请求，避免修改原对象
            prepared_request = req.copy()

            # 更新重定向历史：hist存储所有重定向响应，resp.history排除初始响应
            hist.append(resp)
            resp.history = hist[1:]

            # 消费响应内容，释放套接字连接（避免连接泄漏）
            try:
                resp.content
            except (ChunkedEncodingError, ContentDecodingError, RuntimeError):
                # 处理解码错误，直接读取原始数据
                resp.raw.read(decode_content=False)

            # 检查重定向次数是否超限
            if len(resp.history) >= self.max_redirects:
                raise TooManyRedirects(
                    f"Exceeded {self.max_redirects} redirects.", response=resp
                )

            # 关闭当前响应，释放连接池资源
            resp.close()

            # 处理无协议的重定向URL（如//example.com/path）
            if url.startswith("//"):
                parsed_rurl = urlparse(resp.url)
                url = ":".join([to_native_string(parsed_rurl.scheme), url])

            # 规范化URL：保留原fragment，重新编码特殊字符
            parsed = urlparse(url)
            if parsed.fragment == "" and previous_fragment:
                parsed = parsed._replace(fragment=previous_fragment)
            elif parsed.fragment:
                previous_fragment = parsed.fragment
            url = parsed.geturl()

            # 处理相对路径重定向（如/path/to/resource）
            if not parsed.netloc:
                url = urljoin(resp.url, requote_uri(url))
            else:
                url = requote_uri(url)

            # 更新请求URL
            prepared_request.url = to_native_string(url)

            # 根据重定向状态码调整请求方法（如302 POST→GET）
            self.rebuild_method(prepared_request, resp)

            # 非永久/临时重定向，清空请求体相关头和内容
            if resp.status_code not in (
                codes.temporary_redirect,
                codes.permanent_redirect,
            ):
                purged_headers = ("Content-Length", "Content-Type", "Transfer-Encoding")
                for header in purged_headers:
                    prepared_request.headers.pop(header, None)
                prepared_request.body = None

            # 清空原有Cookie头，重新合并Cookie
            headers = prepared_request.headers
            headers.pop("Cookie", None)
            extract_cookies_to_jar(prepared_request._cookies, req, resp.raw)
            merge_cookies(prepared_request._cookies, self.cookies)
            prepared_request.prepare_cookies(prepared_request._cookies)

            # 重新解析代理和认证信息
            proxies = self.rebuild_proxies(prepared_request, proxies)
            self.rebuild_auth(prepared_request, resp)

            # 尝试重置请求体指针（用于重定向时重新发送请求）
            rewindable = prepared_request._body_position is not None and (
                "Content-Length" in headers or "Transfer-Encoding" in headers
            )
            if rewindable:
                rewind_body(prepared_request)

            # 更新请求对象为新的预处理请求
            req = prepared_request

            # 根据参数生成Request/Response对象
            if yield_requests:
                yield req
            else:
                # 发送重定向请求（禁止自动重定向，由当前函数统一处理）
                resp = self.send(
                    req,
                    stream=stream,
                    timeout=timeout,
                    verify=verify,
                    cert=cert,
                    proxies=proxies,
                    allow_redirects=False,
                    **adapter_kwargs,
                )

                # 提取新响应的Cookie到会话CookieJar
                extract_cookies_to_jar(self.cookies, prepared_request, resp.raw)

                # 获取下一个重定向目标
                url = self.get_redirect_target(resp)
                yield resp

    def rebuild_auth(self, prepared_request, response):
        """
        重定向时重新构建认证信息：跨域移除原有认证，尝试从.netrc获取新认证

        :param prepared_request: 预处理请求对象
        :param response: 触发重定向的响应对象
        """
        headers = prepared_request.headers
        url = prepared_request.url

        # 需移除认证头时，删除Authorization
        if "Authorization" in headers and self.should_strip_auth(
            response.request.url, url
        ):
            del headers["Authorization"]

        # 从.netrc文件获取新域名的认证信息（若开启trust_env）
        new_auth = get_netrc_auth(url) if self.trust_env else None
        if new_auth is not None:
            prepared_request.prepare_auth(new_auth)

    def rebuild_proxies(self, prepared_request, proxies):
        """
        重定向时重新解析代理配置：考虑NO_PROXY，添加代理认证头

        :param prepared_request: 预处理请求对象
        :param proxies: 原始代理配置
        :return: 合并后的代理配置
        """
        headers = prepared_request.headers
        scheme = urlparse(prepared_request.url).scheme
        # 解析最终代理配置（合并环境变量、NO_PROXY等）
        new_proxies = resolve_proxies(prepared_request, proxies, self.trust_env)

        # 移除原有代理认证头，重新生成
        if "Proxy-Authorization" in headers:
            del headers["Proxy-Authorization"]

        # 提取代理URL中的认证信息，生成Proxy-Authorization头
        # 仅非HTTPS协议添加（避免TLS隧道泄露认证信息）
        try:
            username, password = get_auth_from_url(new_proxies[scheme])
        except KeyError:
            username, password = None, None

        if not scheme.startswith("https") and username and password:
            headers["Proxy-Authorization"] = _basic_auth_str(username, password)

        return new_proxies

    def rebuild_method(self, prepared_request, response):
        """
        根据重定向状态码调整请求方法（兼容浏览器行为）

        :param prepared_request: 预处理请求对象
        :param response: 触发重定向的响应对象
        """
        method = prepared_request.method

        # RFC 7231规范：303 See Other → GET（HEAD除外）
        if response.status_code == codes.see_other and method != "HEAD":
            method = "GET"

        # 浏览器兼容：302 Found → GET（HEAD除外）
        if response.status_code == codes.found and method != "HEAD":
            method = "GET"

        # 兼容旧版行为：301 Moved Permanently + POST → GET
        if response.status_code == codes.moved and method == "POST":
            method = "GET"

        prepared_request.method = method


class Session(SessionRedirectMixin):
    """
    Requests会话类：核心类，管理Cookie、连接池、请求配置等持久化状态

    核心特性：
    - Cookie持久化：会话内所有请求共享Cookie
    - 连接池复用：减少TCP连接建立开销
    - 配置复用：统一设置headers/auth/proxies等
    - 重定向处理：自动处理HTTP重定向

    基础用法::

      >>> import requests
      >>> s = requests.Session()
      >>> s.get('https://httpbin.org/get')
      <Response [200]>

    上下文管理器用法（自动关闭连接）::

      >>> with requests.Session() as s:
      ...     s.get('https://httpbin.org/get')
      <Response [200]>
    """

    # 序列化时需要保留的属性列表
    __attrs__ = [
        "headers",
        "cookies",
        "auth",
        "proxies",
        "hooks",
        "params",
        "verify",
        "cert",
        "adapters",
        "stream",
        "trust_env",
        "max_redirects",
    ]

    """
    【设计模式：工厂模式】Session 作为请求对象的工厂，统一创建 Request/Response 实例
    同时实现【单例模式】：一个 Session 对应一个连接池，复用 TCP 连接
    """
    def __init__(self):
        #: 大小写不敏感的请求头字典，会话内所有请求默认使用
        self.headers = default_headers()

        #: 默认认证信息（元组/认证对象），会话内所有请求默认使用
        self.auth = None

        #: 代理配置字典，格式：{'http': 'http://proxy:port', 'https': 'https://proxy:port'}
        self.proxies = {}

        #: 钩子函数字典，支持的钩子：request/send/response
        self.hooks = default_hooks()

        #: 查询参数字典，会话内所有请求默认携带这些参数
        self.params = {}

        #: 是否流式响应（默认False，立即下载全部内容）
        self.stream = False

        #: SSL证书验证开关（默认True，验证服务器证书）
        #: 设置为False会导致MITM攻击风险，仅测试环境使用
        self.verify = True

        #: SSL客户端证书（字符串：证书路径；元组：(证书路径, 私钥路径)）
        self.cert = None

        #: 最大重定向次数（默认30次，超出抛TooManyRedirects）
        self.max_redirects = DEFAULT_REDIRECT_LIMIT

        #: 是否信任环境变量（默认True，读取HTTP_PROXY/NO_PROXY等）
        self.trust_env = True

        #: 会话CookieJar，存储所有请求的Cookie
        self.cookies = cookiejar_from_dict({})

        # 初始化连接适配器：有序字典保证挂载顺序
        self.adapters = OrderedDict()
        # 挂载HTTP/HTTPS适配器，处理对应协议的请求
        self.mount("https://", HTTPAdapter())
        self.mount("http://", HTTPAdapter())

    def __enter__(self):
        """上下文管理器进入方法，返回自身"""
        return self

    def __exit__(self, *args):
        """上下文管理器退出方法，关闭所有适配器"""
        self.close()

    def prepare_request(self, request):
        """
        合并会话配置和请求配置，生成PreparedRequest对象（最终发送的请求）

        :param request: Request对象（原始请求）
        :return: PreparedRequest对象
        """
        # 处理Cookie：转为CookieJar，合并会话Cookie
        cookies = request.cookies or {}
        if not isinstance(cookies, cookielib.CookieJar):
            cookies = cookiejar_from_dict(cookies)
        merged_cookies = merge_cookies(
            merge_cookies(RequestsCookieJar(), self.cookies), cookies
        )

        # 处理认证：优先使用请求级，无则从.netrc获取（开启trust_env时）
        auth = request.auth
        if self.trust_env and not auth and not self.auth:
            auth = get_netrc_auth(request.url)

        # 生成预处理请求对象，合并所有配置
        p = PreparedRequest()
        p.prepare(
            method=request.method.upper(),  # 方法转为大写（兼容小写输入）
            url=request.url,
            files=request.files,
            data=request.data,
            json=request.json,
            headers=merge_setting(
                request.headers, self.headers, dict_class=CaseInsensitiveDict
            ),
            params=merge_setting(request.params, self.params),
            auth=merge_setting(auth, self.auth),
            cookies=merged_cookies,
            hooks=merge_hooks(request.hooks, self.hooks),
        )
        return p

    def request(
        self,
        method,
        url,
        params=None,
        data=None,
        headers=None,
        cookies=None,
        files=None,
        auth=None,
        timeout=None,
        allow_redirects=True,
        proxies=None,
        hooks=None,
        stream=None,
        verify=None,
        cert=None,
        json=None,
    ):
        """
        构建Request对象 → 预处理 → 发送 → 返回Response对象
        所有HTTP方法（get/post/put等）的核心入口

        :param method: HTTP方法（GET/POST/PUT等）
        :param url: 请求URL
        :param params: URL查询参数（字典/字节串）
        :param data: 请求体数据（字典/字节串/文件对象）
        :param json: JSON请求体（自动序列化，设置Content-Type为application/json）
        :param headers: 请求头字典
        :param cookies: Cookie字典/CookieJar
        :param files: 文件上传字典（{'name': file-object}）
        :param auth: 认证信息（元组/认证对象）
        :param timeout: 超时时间（浮点数/元组(连接超时, 读取超时)）
        :param allow_redirects: 是否允许重定向（默认True）
        :param proxies: 代理配置字典
        :param hooks: 钩子函数字典
        :param stream: 是否流式响应（默认False）
        :param verify: SSL证书验证（布尔值/CA证书路径）
        :param cert: SSL客户端证书（字符串/元组）
        :return: Response对象
        """
        # 创建原始Request对象
        req = Request(
            method=method.upper(),
            url=url,
            headers=headers,
            files=files,
            data=data or {},
            json=json,
            params=params or {},
            auth=auth,
            cookies=cookies,
            hooks=hooks,
        )
        # 预处理请求
        prep = self.prepare_request(req)

        # 合并代理配置
        proxies = proxies or {}

        # 合并环境配置（代理/stream/verify/cert）
        settings = self.merge_environment_settings(
            prep.url, proxies, stream, verify, cert
        )

        # 发送请求的参数
        send_kwargs = {
            "timeout": timeout,
            "allow_redirects": allow_redirects,
        }
        send_kwargs.update(settings)
        # 发送请求
        resp = self.send(prep, **send_kwargs)

        return resp

    def get(self, url, **kwargs):
        r"""
        发送GET请求（封装request方法）

        :param url: 请求URL
        :param \*\*kwargs: request方法的其他参数
        :return: Response对象
        """
        # GET请求默认允许重定向
        kwargs.setdefault("allow_redirects", True)
        return self.request("GET", url, **kwargs)

    def options(self, url, **kwargs):
        r"""
        发送OPTIONS请求（封装request方法）

        :param url: 请求URL
        :param \*\*kwargs: request方法的其他参数
        :return: Response对象
        """
        # OPTIONS请求默认允许重定向
        kwargs.setdefault("allow_redirects", True)
        return self.request("OPTIONS", url, **kwargs)

    def head(self, url, **kwargs):
        r"""
        发送HEAD请求（封装request方法）

        :param url: 请求URL
        :param \*\*kwargs: request方法的其他参数
        :return: Response对象
        """
        # HEAD请求默认禁止重定向
        kwargs.setdefault("allow_redirects", False)
        return self.request("HEAD", url, **kwargs)

    def post(self, url, data=None, json=None, **kwargs):
        r"""
        发送POST请求（封装request方法）

        :param url: 请求URL
        :param data: 请求体数据
        :param json: JSON请求体
        :param \*\*kwargs: request方法的其他参数
        :return: Response对象
        """
        return self.request("POST", url, data=data, json=json, **kwargs)

    def put(self, url, data=None, **kwargs):
        r"""
        发送PUT请求（封装request方法）

        :param url: 请求URL
        :param data: 请求体数据
        :param \*\*kwargs: request方法的其他参数
        :return: Response对象
        """
        return self.request("PUT", url, data=data, **kwargs)

    def patch(self, url, data=None, **kwargs):
        r"""
        发送PATCH请求（封装request方法）

        :param url: 请求URL
        :param data: 请求体数据
        :param \*\*kwargs: request方法的其他参数
        :return: Response对象
        """
        return self.request("PATCH", url, data=data, **kwargs)

    def delete(self, url, **kwargs):
        r"""
        发送DELETE请求（封装request方法）

        :param url: 请求URL
        :param \*\*kwargs: request方法的其他参数
        :return: Response对象
        """
        return self.request("DELETE", url, **kwargs)

    def send(self, request, **kwargs):
        """
        发送预处理请求（PreparedRequest），核心发送逻辑

        :param request: PreparedRequest对象
        :param \*\*kwargs: 发送参数（timeout/allow_redirects等）
        :return: Response对象
        """
        # 设置默认参数（会话级配置）
        kwargs.setdefault("stream", self.stream)
        kwargs.setdefault("verify", self.verify)
        kwargs.setdefault("cert", self.cert)
        if "proxies" not in kwargs:
            kwargs["proxies"] = resolve_proxies(request, self.proxies, self.trust_env)

        # 防护：禁止直接发送Request对象（必须预处理）
        if isinstance(request, Request):
            raise ValueError("You can only send PreparedRequests.")

        # 提取重定向和钩子参数
        allow_redirects = kwargs.pop("allow_redirects", True)
        stream = kwargs.get("stream")
        hooks = request.hooks

        # 获取对应URL协议的适配器（如https→HTTPAdapter）
        adapter = self.get_adapter(url=request.url)

        # 记录请求开始时间
        start = preferred_clock()

        # 调用适配器发送请求
        r = adapter.send(request, **kwargs)

        # 计算请求耗时，赋值给Response对象
        elapsed = preferred_clock() - start
        r.elapsed = timedelta(seconds=elapsed)

        # 触发response钩子
        r = dispatch_hook("response", hooks, r, **kwargs)

        # 持久化Cookie：包括重定向历史的Cookie
        if r.history:
            for resp in r.history:
                extract_cookies_to_jar(self.cookies, resp.request, resp.raw)
        extract_cookies_to_jar(self.cookies, request, r.raw)

        # 处理重定向（允许重定向时）
        if allow_redirects:
            gen = self.resolve_redirects(r, request, **kwargs)
            history = [resp for resp in gen]
        else:
            history = []

        # 整理重定向历史：将原始响应插入头部，最终响应为最后一个
        if history:
            history.insert(0, r)
            r = history.pop()
            r.history = history

        # 不允许重定向时，保存下一个重定向请求（供Response.next()使用）
        if not allow_redirects:
            try:
                r._next = next(
                    self.resolve_redirects(r, request, yield_requests=True, **kwargs)
                )
            except StopIteration:
                pass

        # 非流式响应，立即下载内容
        if not stream:
            r.content

        return r

    def merge_environment_settings(self, url, proxies, stream, verify, cert):
        """
        合并环境配置（代理/stream/verify/cert）和会话配置

        :param url: 请求URL
        :param proxies: 原始代理配置
        :param stream: 请求级stream配置
        :param verify: 请求级verify配置
        :param cert: 请求级cert配置
        :return: 合并后的配置字典
        """
        # 信任环境时，读取环境变量中的代理和CA证书配置
        if self.trust_env:
            # 合并环境变量代理
            no_proxy = proxies.get("no_proxy") if proxies is not None else None
            env_proxies = get_environ_proxies(url, no_proxy=no_proxy)
            for k, v in env_proxies.items():
                proxies.setdefault(k, v)

            # 读取环境变量中的CA证书路径
            if verify is True or verify is None:
                verify = (
                    os.environ.get("REQUESTS_CA_BUNDLE")
                    or os.environ.get("CURL_CA_BUNDLE")
                    or verify
                )

        # 合并所有配置（请求级优先于会话级）
        proxies = merge_setting(proxies, self.proxies)
        stream = merge_setting(stream, self.stream)
        verify = merge_setting(verify, self.verify)
        cert = merge_setting(cert, self.cert)

        return {"proxies": proxies, "stream": stream, "verify": verify, "cert": cert}

    def get_adapter(self, url):
        """
        根据URL协议获取对应的连接适配器

        :param url: 请求URL
        :return: BaseAdapter子类实例（如HTTPAdapter）
        :raise InvalidSchema: 无匹配的适配器（如非http/https协议）
        """
        for prefix, adapter in self.adapters.items():
            if url.lower().startswith(prefix.lower()):
                return adapter

        # 无匹配适配器，抛出异常
        raise InvalidSchema(f"No connection adapters were found for {url!r}")

    def close(self):
        """关闭所有适配器，释放连接池资源"""
        for v in self.adapters.values():
            v.close()

    def mount(self, prefix, adapter):
        """
        挂载连接适配器到指定URL前缀（如'https://'）
        适配器按前缀长度降序排列，保证长前缀优先匹配

        :param prefix: URL前缀（如'https://example.com'）
        :param adapter: BaseAdapter子类实例
        """
        self.adapters[prefix] = adapter
        # 找出所有比当前前缀短的键，移到字典末尾（保证长前缀优先）
        keys_to_move = [k for k in self.adapters if len(k) < len(prefix)]
        for key in keys_to_move:
            self.adapters[key] = self.adapters.pop(key)

    def __getstate__(self):
        """序列化方法：仅保留__attrs__中的属性"""
        state = {attr: getattr(self, attr, None) for attr in self.__attrs__}
        return state

    def __setstate__(self, state):
        """反序列化方法：恢复__attrs__中的属性"""
        for attr, value in state.items():
            setattr(self, attr, value)


def session():
    """
    创建Session对象（兼容旧版本的废弃方法）

    .. deprecated:: 1.0.0
        该方法已废弃，建议直接使用Session类：requests.Session()
        未来版本可能移除该方法。

    :rtype: Session
    """
    return Session()