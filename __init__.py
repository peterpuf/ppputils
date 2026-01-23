"""
ppputils - Peter Puff Private Utils
"""

__version__ = '0.0.1'

# 使用相对导入，避免循环依赖
# 导入简单版本的print（不支持set_args），用于 from ppputils import print
from .format_utils import print_simple as print
from .format_utils import (
    set_print_with_prefix,
    print_with_level,
    print_with_tag,
    print_with_color,
    print_debug,
    print_error,
    print_warning,
)

__all__ = [
    'print',
    'set_print_with_prefix',
    'print_with_level',
    'print_with_tag',
    'print_with_color',
    'print_debug',
    'print_error',
    'print_warning',
]
