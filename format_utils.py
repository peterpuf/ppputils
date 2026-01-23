import datetime
import builtins
import sys

original_print = builtins.print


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
        original_print(f"[{current_time}] | {prefix} |", *args, **kwargs)

    builtins.print = new_print


def _print_with_timestamp(*args, **kwargs):
    """
    带时间戳的print函数
    """
    current_time = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    original_print(f"[{current_time}]", *args, **kwargs)


# 创建一个可调用的类，使其可以像函数一样使用，并在导入时自动替换全局print
class PrintWrapper:
    """
    Print包装类，支持自动替换全局print
    使用方式:
        from ppputils.format_utils import print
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


# 创建print实例，这会触发自动替换全局print
print = PrintWrapper()
