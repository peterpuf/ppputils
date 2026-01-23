from setuptools import setup

setup(
    name='ppputils',
    version='0.0.1',
    packages=['ppputils'],
    package_dir={'ppputils': '.'},
    description='Peter Puff Private Utils',
    # python3，readme文件中文报错
    long_description_content_type='text/markdown',
    url='https://github.com/puffhub/ppputils',
    author='Peter Puff',
    author_email='',
    license='MIT',
    install_requires=[
        # 依赖列表
        'requests',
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
    ],
)
