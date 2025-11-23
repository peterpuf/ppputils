"""
测试类
"""
import time

# from main.formats import set_print_with_prefix
# from ip.get_pub_ip import *
from format_utils import set_print_with_prefix
from ppputils.ip.get_pub_ip import get_pub_ip_detail
if __name__ == '__main__':
    s = time.time()

    x = get_pub_ip_detail()

    set_print_with_prefix("asdasda")
    print(x, time.time() - s)