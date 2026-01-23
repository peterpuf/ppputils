"""
测试类
"""
import time

# from main.formats import set_print_with_prefix
from ip_utils import *
from format_utils import set_print_with_prefix

if __name__ == '__main__':
    s = time.time()
    x = get_pub_ip_with_detail()
    print(x, time.time() - s)
