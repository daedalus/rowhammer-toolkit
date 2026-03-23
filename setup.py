import os
import subprocess
import sys
from setuptools import setup, find_packages
from setuptools.command.build_ext import build_ext


class custom_build_ext(build_ext):
    """Custom build_ext that compiles hammer_core.c during installation."""

    def run(self):
        self.compile_hammer_core()
        super().run()

    def compile_hammer_core(self):
        src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hammer_core.c")
        
        # Determine output directory - for editable installs this is build_lib
        dst_dir = getattr(self, 'build_lib', self.build_dir)
        if dst_dir is None:
            dst_dir = self.build_dir
            
        dst = os.path.join(dst_dir, "hammer_core.so")

        if not os.path.exists(dst_dir):
            os.makedirs(dst_dir, exist_ok=True)

        # Only compile if source is newer than destination or destination doesn't exist
        if not os.path.exists(dst) or os.path.getmtime(src) > os.path.getmtime(dst):
            print(f"Compiling {src} -> {dst}")
            result = subprocess.run(
                ["gcc", "-O2", "-shared", "-fPIC", "-o", dst, src],
                capture_output=True,
                text=True,
            )
            if result.returncode != 0:
                print(f"Compilation failed: {result.stderr}", file=sys.stderr)
                sys.exit(1)

    def get_ext_filename(self, ext_name):
        if ext_name == "hammer_core":
            return "hammer_core.so"
        return super().get_ext_filename(ext_name)


setup(
    name="rowhammer-toolkit",
    version="0.1.0",
    description="Rootless Rowhammer research toolkit with DRAMA bank targeting",
    author="Research Team",
    packages=find_packages(where="src"),
    package_dir={"": "src"},
    cmdclass={"build_ext": custom_build_ext},
    install_requires=[],
    extras_require={
        "dev": [
            "pytest>=7.0",
            "pytest-cov>=4.0",
            "pytest-mock>=3.10",
        ]
    },
    entry_points={
        "console_scripts": [
            "rowhammer=rowhammer.__main__:main",
        ]
    },
)