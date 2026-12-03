import sys

from setuptools import setup

# Test case for dependency names that contain hyphens and dots

is_python3 = (
    sys.version_info.major == 3
)

setup(
    name='punctuated-names-project',
    version='1.0.0',
    install_requires=[
        'python-dateutil==2.8.2',
        "zope.interface == 5.4.0",
    ] + """
typing-extensions==4.12.2
""".split(),
)
