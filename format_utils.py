import datetime
import builtins
import sys
import inspect
import os

original_print = builtins.print
_original_print = builtins.print  # 保存原始print的别名


def set_print_with_prefix(prefix):
    """
    重定义print函数, 加入日期时间打印及自定义前缀内容
    使用方式:
        from ppputils.format_utils import set_print_with_prefix
        set_print_with_prefix("prefix")
        print("123123")
    :param prefix: 自定义前缀
    :return:
    """

    def new_print(*args, **kwargs):
        current_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        # 获取调用位置信息
        frame = inspect.currentframe().f_back
        filename = os.path.basename(frame.f_code.co_filename)
        lineno = frame.f_lineno
        original_print(f"[{current_time}] | {prefix} | [{filename}:{lineno}]", *args, **kwargs)

    builtins.print = new_print


def _print_with_timestamp(*args, **kwargs):
    """
    带时间戳、文件名和行号的print函数
    """
    current_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    # 获取调用位置信息
    frame = inspect.currentframe().f_back
    filename = os.path.basename(frame.f_code.co_filename)
    lineno = frame.f_lineno
    _original_print(f"[{current_time}] [{filename}:{lineno}]", *args, **kwargs)


# 创建一个可调用的类，使其可以像函数一样使用，并在导入时自动替换全局print
class PrintWrapper:
    """
    Print包装类，支持自动替换全局print（简单版本，不支持set_args）
    使用方式:
        from ppputils import print
        print("123123")  # 自动替换全局print，之后所有print调用都会带时间戳
    """
    
    _replaced = False
    
    def __init__(self):
        # 当这个类被实例化时（即被导入时），自动替换全局print
        if not PrintWrapper._replaced:
            builtins.print = _print_with_timestamp
            PrintWrapper._replaced = True
    
    def __call__(self, *args, **kwargs):
        """调用时执行带时间戳的print"""
        _print_with_timestamp(*args, **kwargs)
    
    def __getattr__(self, name):
        """支持其他print方法的调用"""
        return getattr(original_print, name)


# 带参数设置的Print包装类
class PrintWrapperWithArgs:
    """
    Print包装类，支持set_args设置参数（自定义版本）
    使用方式:
        from ppputils.format_utils import print
        print.set_args(A=1, B=2, C=3)
        print("消息")  # 输出: [时间] [文件] [行号] [A:1] [B:2] [C:3] 消息
    """
    
    _replaced = False
    _args = {}  # 存储设置的参数
    
    def __init__(self):
        # 当这个类被实例化时（即被导入时），自动替换全局print
        if not PrintWrapperWithArgs._replaced:
            builtins.print = self._print_with_args
            PrintWrapperWithArgs._replaced = True
    
    def set_args(self, **kwargs):
        """
        设置要显示的参数
        使用方式:
            print.set_args(A=1, B=2, C=3)
        """
        PrintWrapperWithArgs._args.update(kwargs)
    
    def clear_args(self):
        """清除所有设置的参数"""
        PrintWrapperWithArgs._args.clear()
    
    def _print_with_args(self, *args, **kwargs):
        """带参数打印的内部方法"""
        current_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
        # 获取调用位置信息
        # 调用栈: 实际调用者 -> __call__ -> _print_with_args
        frame = inspect.currentframe()
        # 找到实际调用者（跳过__call__方法）
        caller_frame = None
        if frame.f_back:
            if frame.f_back.f_code.co_name == '__call__':
                caller_frame = frame.f_back.f_back
            else:
                caller_frame = frame.f_back
        
        if caller_frame:
            filename = os.path.basename(caller_frame.f_code.co_filename)
            lineno = caller_frame.f_lineno
        else:
            filename = "unknown"
            lineno = 0
        
        # 构建参数字符串
        args_str = ""
        if PrintWrapperWithArgs._args:
            args_parts = [f"[{k}:{v}]" for k, v in PrintWrapperWithArgs._args.items()]
            args_str = " " + " ".join(args_parts)
        
        _original_print(f"[{current_time}] [{filename}:{lineno}]{args_str}", *args, **kwargs)
    
    def __call__(self, *args, **kwargs):
        """调用时执行带时间戳和参数的print"""
        self._print_with_args(*args, **kwargs)
    
    def __getattr__(self, name):
        """支持其他print方法的调用"""
        return getattr(original_print, name)


# 创建两个print实例
# 简单版本：用于从ppputils导入（不支持set_args）
print_simple = PrintWrapper()

# 自定义版本：用于从format_utils导入（支持set_args）
print = PrintWrapperWithArgs()


# 其他带参数的print函数
def print_with_level(level: str = "INFO", *args, **kwargs):
    """
    带日志级别的print函数
    使用方式:
        from ppputils.format_utils import print_with_level
        print_with_level("ERROR", "发生错误")
    :param level: 日志级别 (INFO, DEBUG, WARNING, ERROR等)
    """
    current_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    frame = inspect.currentframe().f_back
    filename = os.path.basename(frame.f_code.co_filename)
    lineno = frame.f_lineno
    _original_print(f"[{current_time}] [{level}] [{filename}:{lineno}]", *args, **kwargs)


def print_with_tag(tag: str, *args, **kwargs):
    """
    带自定义标签的print函数
    使用方式:
        from ppputils.format_utils import print_with_tag
        print_with_tag("API", "请求开始")
    :param tag: 自定义标签
    """
    current_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    frame = inspect.currentframe().f_back
    filename = os.path.basename(frame.f_code.co_filename)
    lineno = frame.f_lineno
    _original_print(f"[{current_time}] [{tag}] [{filename}:{lineno}]", *args, **kwargs)


def print_with_color(color: str = "white", *args, **kwargs):
    """
    带颜色的print函数（终端颜色代码）
    使用方式:
        from ppputils.format_utils import print_with_color
        print_with_color("red", "错误信息")
    :param color: 颜色 (red, green, yellow, blue, magenta, cyan, white)
    """
    color_codes = {
        "red": "\033[91m",
        "green": "\033[92m",
        "yellow": "\033[93m",
        "blue": "\033[94m",
        "magenta": "\033[95m",
        "cyan": "\033[96m",
        "white": "\033[97m",
    }
    reset_code = "\033[0m"
    color_code = color_codes.get(color.lower(), color_codes["white"])
    
    current_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    frame = inspect.currentframe().f_back
    filename = os.path.basename(frame.f_code.co_filename)
    lineno = frame.f_lineno
    _original_print(f"{color_code}[{current_time}] [{filename}:{lineno}]{reset_code}", *args, **kwargs)


def print_debug(*args, **kwargs):
    """
    调试用的print函数
    使用方式:
        from ppputils.format_utils import print_debug
        print_debug("调试信息")
    """
    print_with_level("DEBUG", *args, **kwargs)


def print_error(*args, **kwargs):
    """
    错误用的print函数
    使用方式:
        from ppputils.format_utils import print_error
        print_error("错误信息")
    """
    print_with_level("ERROR", *args, **kwargs)


def print_warning(*args, **kwargs):
    """
    警告用的print函数
    使用方式:
        from ppputils.format_utils import print_warning
        print_warning("警告信息")
    """
    print_with_level("WARNING", *args, **kwargs)
