from setuptools import setup, find_packages

setup(
    name="reconforge",
    version="0.2.0",
    description="Advanced Web Reconnaissance & Endpoint Discovery Framework",
    author="Abdul Salam",
    author_email="contact@salamcs.app",
    url="https://salamcs.app",
    packages=find_packages(),
    python_requires=">=3.8",
    install_requires=[
        "requests>=2.28.0",
        "beautifulsoup4>=4.11.0",
        "jsbeautifier>=1.14.0",
        "lxml>=4.9.0",
        "urllib3>=1.26.0",
    ],
    entry_points={
        "console_scripts": [
            "reconforge=reconforge.cli:main",
        ],
    },
)
