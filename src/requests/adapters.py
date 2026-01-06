"""
requests.adapters
~~~~~~~~~~~~~~~~~

This module contains the transport adapters that Requests uses to define
and maintain connections.
该模块包含Requests的传输适配器，用于定义和管理HTTP/HTTPS连接（基于urllib3封装）
"""

# 导入基础模块
import os.path          # 路径处理，验证证书/密钥文件存在性
import socket  # noqa: F401 导入但未直接使用，保留供子类/扩展使用
import typing           # 类型注解（仅类型检查时生效）
import warnings         # 警告提示，用于弃用特性提醒

# 导入urllib3异常（底层连接异常）
from urllib3.exceptions import ClosedPoolError, ConnectTimeoutError
from urllib3.exceptions import HTTPError as _HTTPError
from urllib3.exceptions import InvalidHeader as _InvalidHeader
from urllib3.exceptions import (
    LocationValueError,
    MaxRetryError,
    NewConnectionError,
    ProtocolError,
)
from urllib3.exceptions import ProxyError as _ProxyError
from urllib3.exceptions import ReadTimeoutError, ResponseError
from urllib3.exceptions import SSLError as _SSLError

# 导入urllib3核心组件
from urllib3.poolmanager import PoolManager, proxy_from_url  # 连接池管理器/代理管理器
from urllib3.util import Timeout as TimeoutSauce             # 超时处理类
from urllib3.util import parse_url                           # URL解析
from urllib3.util.retry import Retry                         # 重试策略类

# 导入Requests内部模块
from .auth import _basic_auth_str                           # Basic认证字符串生成
from .compat import basestring, urlparse                    # 兼容性模块（Python2/3）
from .cookies import extract_cookies_to_jar                 # 提取Cookie到CookieJar
from .exceptions import (                                   # Requests异常类
    ConnectionError,
    ConnectTimeout,
    InvalidHeader,
    InvalidProxyURL,
    InvalidSchema,
    InvalidURL,
    ProxyError,
    ReadTimeout,
    RetryError,
    SSLError,
)
from .models import Response                                # Requests响应对象
from .structures import CaseInsensitiveDict                 # 大小写不敏感字典（请求头）
from .utils import (                                        # 工具函数
    DEFAULT_CA_BUNDLE_PATH,    # 默认CA证书路径
    extract_zipped_paths,      # 提取压缩包中的证书路径
    get_auth_from_url,         # 从URL提取认证信息（user:pass@proxy）
    get_encoding_from_headers, # 从响应头提取编码
    prepend_scheme_if_needed,  # 为URL补充协议（如proxy→http://proxy）
    select_proxy,              # 根据URL选择匹配的代理
    urldefragauth,             # 移除URL中的片段和认证信息
)

# 导入SOCKS代理支持（可选，缺失则抛出异常）
try:
    from urllib3.contrib.socks import SOCKSProxyManager
except ImportError:
    # 无SOCKS依赖时，定义占位函数抛异常
    def SOCKSProxyManager(*args, **kwargs):
        raise InvalidSchema("Missing dependencies for SOCKS support.")

# 仅类型检查时导入（避免运行时依赖）
if typing.TYPE_CHECKING:
    from .models import PreparedRequest

# 连接池默认配置常量
DEFAULT_POOLBLOCK = False       # 连接池是否阻塞（无空闲连接时）
DEFAULT_POOLSIZE = 10           # 默认连接池大小
DEFAULT_RETRIES = 0             # 默认重试次数
DEFAULT_POOL_TIMEOUT = None     # 默认连接池超时


def _urllib3_request_context(
    request: "PreparedRequest",
    verify: "bool | str | None",
    client_cert: "typing.Tuple[str, str] | str | None",
    poolmanager: "PoolManager",
) -> "(typing.Dict[str, typing.Any], typing.Dict[str, typing.Any])":
    """
    构建urllib3连接池的上下文参数（主机参数+SSL参数）
    核心作用：根据请求和TLS配置，生成urllib3 PoolKey所需的参数

    :param request: 预处理请求对象
    :param verify: TLS验证开关/CA证书路径
    :param client_cert: 客户端证书（字符串路径/元组(证书,密钥)）
    :param poolmanager: urllib3连接池管理器
    :return: 元组(host_params, pool_kwargs)
             - host_params: 主机参数（scheme/host/port）
             - pool_kwargs: 连接池SSL参数（cert_reqs/ca_certs等）
    """
    host_params = {}      # 主机相关参数（用于选择连接池）
    pool_kwargs = {}      # 连接池SSL配置参数
    parsed_request_url = urlparse(request.url)  # 解析请求URL
    scheme = parsed_request_url.scheme.lower()  # 协议（转为小写）
    port = parsed_request_url.port              # 端口

    # 默认要求验证服务器证书（CERT_REQUIRED）
    cert_reqs = "CERT_REQUIRED"
    if verify is False:
        # 禁用证书验证（不安全，仅测试用）
        cert_reqs = "CERT_NONE"
    elif isinstance(verify, str):
        # 自定义CA证书路径：文件/目录
        if not os.path.isdir(verify):
            pool_kwargs["ca_certs"] = verify    # CA证书文件路径
        else:
            pool_kwargs["ca_cert_dir"] = verify # CA证书目录路径
    pool_kwargs["cert_reqs"] = cert_reqs        # 证书验证要求

    # 处理客户端证书（mTLS）
    if client_cert is not None:
        if isinstance(client_cert, tuple) and len(client_cert) == 2:
            # 元组形式：(证书文件路径, 私钥文件路径)
            pool_kwargs["cert_file"] = client_cert[0]
            pool_kwargs["key_file"] = client_cert[1]
        else:
            # 字符串形式：仅证书文件路径（证书+私钥合并在一个文件）
            pool_kwargs["cert_file"] = client_cert

    # 组装主机参数
    host_params = {
        "scheme": scheme,
        "host": parsed_request_url.hostname,
        "port": port,
    }
    return host_params, pool_kwargs


class BaseAdapter:
    """
    所有传输适配器的基类（抽象类）
    定义适配器的核心接口：send/close，子类需实现这些方法
    """

    def __init__(self):
        super().__init__()

    def send(
        self, request, stream=False, timeout=None, verify=True, cert=None, proxies=None
    ):
        """
        发送预处理请求（核心接口），子类必须实现

        :param request: 预处理请求对象（PreparedRequest）
        :param stream: 是否流式响应（True则不立即下载内容）
        :param timeout: 超时时间（浮点数/元组(连接超时,读取超时)）
        :param verify: TLS验证开关/CA证书路径
        :param cert: 客户端证书路径/元组
        :param proxies: 代理配置字典
        :raise NotImplementedError: 未实现时抛出
        """
        raise NotImplementedError

    def close(self):
        """
        清理适配器资源（核心接口），子类必须实现
        通常用于关闭连接池、释放资源
        """
        raise NotImplementedError


class HTTPAdapter(BaseAdapter):
    """
    Requests内置的HTTP/HTTPS传输适配器（基于urllib3封装）
    实现Transport Adapter接口，管理连接池、TLS认证、代理、重试等核心功能
    通常由Session类自动创建和挂载（如Session.mount('http://', HTTPAdapter())）

    :param pool_connections: 缓存的urllib3连接池数量
    :param pool_maxsize: 每个连接池的最大连接数
    :param max_retries: 最大重试次数（仅重试DNS/连接/超时错误，不重试服务器返回的错误）
                        可传入urllib3.Retry对象实现精细化重试控制
    :param pool_block: 连接池无空闲连接时是否阻塞（False则立即抛出异常）

    使用示例::

      >>> import requests
      >>> s = requests.Session()
      >>> a = requests.adapters.HTTPAdapter(max_retries=3)  # 设置重试3次
      >>> s.mount('http://', a)  # 所有http请求使用该适配器
    """

    # 序列化时需要保留的属性列表
    __attrs__ = [
        "max_retries",
        "config",
        "_pool_connections",
        "_pool_maxsize",
        "_pool_block",
    ]

    def __init__(
        self,
        pool_connections=DEFAULT_POOLSIZE,
        pool_maxsize=DEFAULT_POOLSIZE,
        max_retries=DEFAULT_RETRIES,
        pool_block=DEFAULT_POOLBLOCK,
    ):
        # 初始化重试策略：默认0次重试（不重试）
        if max_retries == DEFAULT_RETRIES:
            self.max_retries = Retry(0, read=False)  # read=False：不重试读取超时
        else:
            # 从整数转换为Retry对象（兼容旧版参数）
            self.max_retries = Retry.from_int(max_retries)

        self.config = {}               # 适配器配置（预留）
        self.proxy_manager = {}        # 代理管理器缓存（key=proxy_url, value=ProxyManager）

        super().__init__()

        # 连接池配置参数
        self._pool_connections = pool_connections
        self._pool_maxsize = pool_maxsize
        self._pool_block = pool_block

        # 初始化urllib3连接池管理器
        self.init_poolmanager(pool_connections, pool_maxsize, block=pool_block)

    def __getstate__(self):
        """
        序列化方法：仅保留__attrs__中的属性
        避免序列化不可pickle的对象（如lambda、连接池）
        """
        return {attr: getattr(self, attr, None) for attr in self.__attrs__}

    def __setstate__(self, state):
        """
        反序列化方法：恢复属性并重新初始化连接池
        proxy_manager/config无法序列化，需重新创建
        """
        # 重置代理管理器和配置（不可序列化）
        self.proxy_manager = {}
        self.config = {}

        # 恢复序列化的属性
        for attr, value in state.items():
            setattr(self, attr, value)

        # 重新初始化连接池
        self.init_poolmanager(
            self._pool_connections, self._pool_maxsize, block=self._pool_block
        )

    def init_poolmanager(
        self, connections, maxsize, block=DEFAULT_POOLBLOCK, **pool_kwargs
    ):
        """
        初始化urllib3 PoolManager（连接池管理器）
        不应由用户代码直接调用，仅用于子类扩展

        :param connections: 缓存的连接池数量
        :param maxsize: 每个连接池的最大连接数
        :param block: 无空闲连接时是否阻塞
        :param pool_kwargs: 传递给PoolManager的额外参数
        """
        # 保存参数用于序列化
        self._pool_connections = connections
        self._pool_maxsize = maxsize
        self._pool_block = block

        # 创建urllib3连接池管理器
        self.poolmanager = PoolManager(
            num_pools=connections,    # 缓存的连接池数量
            maxsize=maxsize,          # 每个连接池的最大连接数
            block=block,              # 无空闲连接时是否阻塞
            **pool_kwargs,            # 额外参数（如SSL配置）
        )

    def proxy_manager_for(self, proxy, **proxy_kwargs):
        """
        获取指定代理的urllib3 ProxyManager（缓存机制，避免重复创建）
        不应由用户代码直接调用，仅用于子类扩展

        :param proxy: 代理URL（如http://proxy:8080、socks5://proxy:1080）
        :param proxy_kwargs: 传递给ProxyManager的额外参数
        :return: urllib3.ProxyManager/SOCKSProxyManager实例
        """
        # 缓存命中：直接返回已创建的代理管理器
        if proxy in self.proxy_manager:
            manager = self.proxy_manager[proxy]
        # SOCKS代理：创建SOCKSProxyManager
        elif proxy.lower().startswith("socks"):
            # 从代理URL提取认证信息（user:pass@proxy）
            username, password = get_auth_from_url(proxy)
            manager = self.proxy_manager[proxy] = SOCKSProxyManager(
                proxy,
                username=username,
                password=password,
                num_pools=self._pool_connections,
                maxsize=self._pool_maxsize,
                block=self._pool_block,
                **proxy_kwargs,
            )
        # HTTP/HTTPS代理：创建普通ProxyManager
        else:
            # 生成代理认证头（Proxy-Authorization）
            proxy_headers = self.proxy_headers(proxy)
            manager = self.proxy_manager[proxy] = proxy_from_url(
                proxy,
                proxy_headers=proxy_headers,
                num_pools=self._pool_connections,
                maxsize=self._pool_maxsize,
                block=self._pool_block,
                **proxy_kwargs,
            )

        return manager

    def cert_verify(self, conn, url, verify, cert):
        """
        配置urllib3连接的TLS证书验证（服务端+客户端）
        不应由用户代码直接调用，仅用于子类扩展

        :param conn: urllib3连接对象
        :param url: 请求URL
        :param verify: TLS验证开关/CA证书路径
        :param cert: 客户端证书路径/元组
        :raise OSError: 证书/密钥文件不存在时抛出
        """
        # 仅HTTPS请求且开启验证时处理CA证书
        if url.lower().startswith("https") and verify:
            cert_loc = None

            # 自定义CA证书路径
            if verify is not True:
                cert_loc = verify

            # 使用默认CA证书路径（未指定自定义路径时）
            if not cert_loc:
                cert_loc = extract_zipped_paths(DEFAULT_CA_BUNDLE_PATH)

            # 验证CA证书路径存在性
            if not cert_loc or not os.path.exists(cert_loc):
                raise OSError(
                    f"Could not find a suitable TLS CA certificate bundle, "
                    f"invalid path: {cert_loc}"
                )

            # 设置服务端证书验证要求
            conn.cert_reqs = "CERT_REQUIRED"

            # 配置CA证书（文件/目录）
            if not os.path.isdir(cert_loc):
                conn.ca_certs = cert_loc      # CA证书文件
            else:
                conn.ca_cert_dir = cert_loc   # CA证书目录
        else:
            # 禁用服务端证书验证
            conn.cert_reqs = "CERT_NONE"
            conn.ca_certs = None
            conn.ca_cert_dir = None

        # 配置客户端证书（mTLS）
        if cert:
            if not isinstance(cert, basestring):
                # 元组形式：(证书文件, 私钥文件)
                conn.cert_file = cert[0]
                conn.key_file = cert[1]
            else:
                # 字符串形式：仅证书文件（包含私钥）
                conn.cert_file = cert
                conn.key_file = None

            # 验证客户端证书/密钥文件存在性
            if conn.cert_file and not os.path.exists(conn.cert_file):
                raise OSError(
                    f"Could not find the TLS certificate file, "
                    f"invalid path: {conn.cert_file}"
                )
            if conn.key_file and not os.path.exists(conn.key_file):
                raise OSError(
                    f"Could not find the TLS key file, invalid path: {conn.key_file}"
                )

    def build_response(self, req, resp):
        """
        将urllib3响应对象转换为Requests Response对象
        不应由用户代码直接调用，仅用于子类扩展

        :param req: 预处理请求对象（PreparedRequest）
        :param resp: urllib3响应对象
        :return: Requests Response对象
        """
        response = Response()

        # 设置状态码（无状态码时设为None）
        response.status_code = getattr(resp, "status", None)

        # 转换响应头为大小写不敏感字典
        response.headers = CaseInsensitiveDict(getattr(resp, "headers", {}))

        # 从响应头提取编码（如Content-Type中的charset）
        response.encoding = get_encoding_from_headers(response.headers)
        response.raw = resp               # 保存原始urllib3响应对象
        response.reason = response.raw.reason  # 响应原因短语（如OK/Not Found）

        # 处理URL编码（字节串转字符串）
        if isinstance(req.url, bytes):
            response.url = req.url.decode("utf-8")
        else:
            response.url = req.url

        # 从响应提取Cookie到Response的CookieJar
        extract_cookies_to_jar(response.cookies, req, resp)

        # 关联请求和连接上下文
        response.request = req
        response.connection = self

        return response

    def build_connection_pool_key_attributes(self, request, verify, cert=None):
        """
        构建urllib3 PoolKey的属性（用于选择连接池）
        PoolKey决定使用哪个连接池：相同参数复用连接池，不同参数新建

        :param request: 预处理请求对象
        :param verify: TLS验证开关/CA证书路径
        :param cert: 客户端证书
        :return: 元组(host_params, pool_kwargs)
                 - host_params: 主机参数（scheme/host/port）
                 - pool_kwargs: SSL参数（cert_reqs/ca_certs等）
        """
        return _urllib3_request_context(request, verify, cert, self.poolmanager)

    def get_connection_with_tls_context(self, request, verify, proxies=None, cert=None):
        """
        获取带TLS上下文的urllib3连接池（替代旧版get_connection）
        核心功能：根据请求、TLS配置、代理选择对应的连接池
        不应由用户代码直接调用，仅用于子类扩展

        :param request: 预处理请求对象
        :param verify: TLS验证开关/CA证书路径
        :param proxies: 代理配置字典
        :param cert: 客户端证书
        :return: urllib3.ConnectionPool实例
        :raise InvalidURL: URL解析失败时抛出
        :raise InvalidProxyURL: 代理URL格式错误时抛出
        """
        # 选择匹配的代理（根据URL和proxies配置）
        proxy = select_proxy(request.url, proxies)
        try:
            # 构建连接池Key参数
            host_params, pool_kwargs = self.build_connection_pool_key_attributes(
                request,
                verify,
                cert,
            )
        except ValueError as e:
            raise InvalidURL(e, request=request)

        # 使用代理的情况
        if proxy:
            # 为代理URL补充协议（如proxy→http://proxy）
            proxy = prepend_scheme_if_needed(proxy, "http")
            proxy_url = parse_url(proxy)
            # 验证代理URL是否包含主机
            if not proxy_url.host:
                raise InvalidProxyURL(
                    "Please check proxy URL. It is malformed "
                    "and could be missing the host."
                )
            # 获取/创建代理管理器
            proxy_manager = self.proxy_manager_for(proxy)
            # 从代理管理器获取连接池
            conn = proxy_manager.connection_from_host(
                **host_params, pool_kwargs=pool_kwargs
            )
        # 不使用代理的情况
        else:
            # 从普通连接池管理器获取连接池（仅协议转为小写）
            conn = self.poolmanager.connection_from_host(
                **host_params, pool_kwargs=pool_kwargs
            )

        return conn

    def get_connection(self, url, proxies=None):
        """
        【已废弃】获取urllib3连接池（旧版接口）
        建议子类使用get_connection_with_tls_context替代
        仅保留用于向后兼容

        :param url: 请求URL
        :param proxies: 代理配置字典
        :return: urllib3.ConnectionPool实例
        :raise DeprecationWarning: 弃用警告
        """
        warnings.warn(
            (
                "`get_connection` has been deprecated in favor of "
                "`get_connection_with_tls_context`. Custom HTTPAdapter subclasses "
                "will need to migrate for Requests>=2.32.2. Please see "
                "https://github.com/psf/requests/pull/6710 for more details."
            ),
            DeprecationWarning,
        )
        proxy = select_proxy(url, proxies)

        if proxy:
            proxy = prepend_scheme_if_needed(proxy, "http")
            proxy_url = parse_url(proxy)
            if not proxy_url.host:
                raise InvalidProxyURL(
                    "Please check proxy URL. It is malformed "
                    "and could be missing the host."
                )
            proxy_manager = self.proxy_manager_for(proxy)
            conn = proxy_manager.connection_from_url(url)
        else:
            # 仅协议转为小写
            parsed = urlparse(url)
            url = parsed.geturl()
            conn = self.poolmanager.connection_from_url(url)

        return conn

    def close(self):
        """
        关闭适配器，清理所有连接池资源
        清空普通连接池和代理连接池，释放所有空闲连接
        """
        self.poolmanager.clear()  # 清空普通连接池
        # 清空所有代理连接池
        for proxy in self.proxy_manager.values():
            proxy.clear()

    def request_url(self, request, proxies):
        """
        生成最终发送的URL（处理代理场景的URL格式）
        - HTTP代理：使用完整URL（如https://example.com/path）
        - 非代理/SOCKS代理：使用路径+查询参数（如/path?key=val）
        不应由用户代码直接调用，仅用于子类扩展

        :param request: 预处理请求对象
        :param proxies: 代理配置字典
        :return: 最终发送的URL字符串
        """
        proxy = select_proxy(request.url, proxies)
        scheme = urlparse(request.url).scheme

        # 判断是否为HTTP代理的HTTP请求（非HTTPS）
        is_proxied_http_request = proxy and scheme != "https"
        using_socks_proxy = False
        if proxy:
            proxy_scheme = urlparse(proxy).scheme.lower()
            using_socks_proxy = proxy_scheme.startswith("socks")

        # 基础URL：路径+查询参数
        url = request.path_url
        # 修复//开头的路径（避免urllib3解析错误）
        if url.startswith("//"):
            url = f"/{url.lstrip('/')}"

        # HTTP代理的HTTP请求：使用完整URL（移除片段和认证信息）
        if is_proxied_http_request and not using_socks_proxy:
            url = urldefragauth(request.url)

        return url

    def add_headers(self, request, **kwargs):
        """
        为请求添加额外头（钩子方法，供子类扩展）
        默认为空实现，子类可重写添加自定义头

        :param request: 预处理请求对象
        :param kwargs: send方法的参数（stream/timeout等）
        """
        pass

    def proxy_headers(self, proxy):
        """
        生成代理认证头（Proxy-Authorization）
        从代理URL提取user:pass，生成Basic认证头
        不应由用户代码直接调用，仅用于子类扩展

        :param proxy: 代理URL（如http://user:pass@proxy:8080）
        :return: 代理头字典（如{"Proxy-Authorization": "Basic dXNlcjpwYXNz"}）
        """
        headers = {}
        # 从代理URL提取认证信息
        username, password = get_auth_from_url(proxy)

        if username:
            # 生成Basic代理认证头
            headers["Proxy-Authorization"] = _basic_auth_str(username, password)

        return headers

    def send(
        self, request, stream=False, timeout=None, verify=True, cert=None, proxies=None
    ):
        """
        发送预处理请求（核心实现）
        流程：获取连接池→配置TLS→构建请求URL→发送请求→转换响应→异常处理

        :param request: 预处理请求对象
        :param stream: 是否流式响应
        :param timeout: 超时时间（浮点数/元组/urllib3.Timeout）
        :param verify: TLS验证开关/CA证书路径
        :param cert: 客户端证书
        :param proxies: 代理配置字典
        :return: Requests Response对象
        :raise ConnectionError: 连接错误（协议错误/系统错误）
        :raise ConnectTimeout: 连接超时
        :raise RetryError: 重试失败（响应错误）
        :raise ProxyError: 代理错误
        :raise SSLError: TLS/SSL错误
        :raise ReadTimeout: 读取超时
        :raise InvalidHeader: 无效请求头
        :raise InvalidURL: 无效URL
        """

        # 第一步：获取带TLS上下文的连接池
        try:
            conn = self.get_connection_with_tls_context(
                request, verify, proxies=proxies, cert=cert
            )
        except LocationValueError as e:
            raise InvalidURL(e, request=request)

        # 第二步：配置TLS证书验证（服务端+客户端）
        self.cert_verify(conn, request.url, verify, cert)
        # 第三步：构建最终请求URL（处理代理场景）
        url = self.request_url(request, proxies)
        # 第四步：添加自定义头（钩子方法）
        self.add_headers(
            request,
            stream=stream,
            timeout=timeout,
            verify=verify,
            cert=cert,
            proxies=proxies,
        )

        # 判断是否启用分块编码（无Content-Length且有请求体时）
        chunked = not (request.body is None or "Content-Length" in request.headers)

        # 处理超时参数：转换为urllib3.Timeout对象
        if isinstance(timeout, tuple):
            try:
                connect, read = timeout
                timeout = TimeoutSauce(connect=connect, read=read)
            except ValueError:
                raise ValueError(
                    f"Invalid timeout {timeout}. Pass a (connect, read) timeout tuple, "
                    f"or a single float to set both timeouts to the same value."
                )
        elif isinstance(timeout, TimeoutSauce):
            # 已是urllib3.Timeout对象，直接使用
            pass
        else:
            # 单个浮点数：连接/读取超时均使用该值
            timeout = TimeoutSauce(connect=timeout, read=timeout)

        # 第五步：发送请求（调用urllib3的urlopen）
        try:
            resp = conn.urlopen(
                method=request.method,          # HTTP方法（GET/POST等）
                url=url,                        # 最终请求URL
                body=request.body,              # 请求体
                headers=request.headers,        # 请求头
                redirect=False,                 # 禁用urllib3重定向（由Session处理）
                assert_same_host=False,         # 允许跨主机请求（代理场景）
                preload_content=False,          # 不预加载内容（支持流式响应）
                decode_content=False,           # 不自动解码内容（由Requests处理）
                retries=self.max_retries,       # 重试策略
                timeout=timeout,                # 超时配置
                chunked=chunked,                # 分块编码
            )

        # 异常处理：转换urllib3异常为Requests异常
        except (ProtocolError, OSError) as err:
            raise ConnectionError(err, request=request)

        except MaxRetryError as e:
            # 连接超时错误
            if isinstance(e.reason, ConnectTimeoutError):
                if not isinstance(e.reason, NewConnectionError):
                    raise ConnectTimeout(e, request=request)
            # 响应错误导致的重试失败
            if isinstance(e.reason, ResponseError):
                raise RetryError(e, request=request)
            # 代理错误
            if isinstance(e.reason, _ProxyError):
                raise ProxyError(e, request=request)
            # TLS/SSL错误（urllib3>=1.22）
            if isinstance(e.reason, _SSLError):
                raise SSLError(e, request=request)
            # 其他重试错误→连接错误
            raise ConnectionError(e, request=request)

        except ClosedPoolError as e:
            # 连接池已关闭
            raise ConnectionError(e, request=request)

        except _ProxyError as e:
            # 代理错误（直接捕获）
            raise ProxyError(e)

        except (_SSLError, _HTTPError) as e:
            # TLS/SSL错误（urllib3<1.22）
            if isinstance(e, _SSLError):
                raise SSLError(e, request=request)
            # 读取超时错误
            elif isinstance(e, ReadTimeoutError):
                raise ReadTimeout(e, request=request)
            # 无效请求头错误
            elif isinstance(e, _InvalidHeader):
                raise InvalidHeader(e, request=request)
            # 其他HTTP错误→直接抛出
            else:
                raise

        # 第六步：转换urllib3响应为Requests响应
        return self.build_response(request, resp)