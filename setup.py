from setuptools import setup
from pathlib import Path

# 读取README文件作为long_description
this_directory = Path(__file__).parent
long_description = (this_directory / "README.md").read_text(encoding='utf-8')

setup(
    name='ppputils',
    version='0.0.3',  # 更新版本号（0.0.2的文件名已被使用过）
    packages=['ppputils'],
    package_dir={'ppputils': '.'},
    description='Peter Puff Private Utils - 实用的Python工具库',
    long_description=long_description,
    long_description_content_type='text/markdown',
    url='https://github.com/puffhub/ppputils',
    author='Peter Puff',
    author_email='peter@puffhub.com',  # 请替换为您的邮箱
    license='MIT',
    install_requires=[
        'requests>=2.25.0',
    ],
    python_requires='>=3.6',
    classifiers=[
        'Development Status :: 3 - Alpha',
        'Intended Audience :: Developers',
        'License :: OSI Approved :: MIT License',
        'Programming Language :: Python :: 3',
        'Programming Language :: Python :: 3.6',
        'Programming Language :: Python :: 3.7',
        'Programming Language :: Python :: 3.8',
        'Programming Language :: Python :: 3.9',
        'Programming Language :: Python :: 3.10',
        'Programming Language :: Python :: 3.11',
        'Programming Language :: Python :: 3.12',
        'Topic :: Software Development :: Libraries :: Python Modules',
        'Topic :: Utilities',
    ],
    keywords='utils print ip format logging',
)
