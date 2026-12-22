"""Compile and exercise portable native view models, without a platform SDK."""
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def main():
    with tempfile.TemporaryDirectory(prefix="lfc-presentation-") as temp:
        work = Path(temp)
        cpp = work / "staff-view-test"
        subprocess.run(["g++", "-std=c++20", "-Wall", "-Wextra", "-Werror", "-pedantic",
                        "-I", str(ROOT / "native/windows"),
                        str(ROOT / "tests/native/windows/presentation_test.cpp"), "-o", str(cpp)], check=True)
        subprocess.run([str(cpp)], check=True)
        subprocess.run(["java", "-m", "jdk.compiler/com.sun.tools.javac.Main",
                        "-Xlint:all", "-Werror", "-d", str(work),
                        str(ROOT / "native/android/lfc/presentation/PublicView.java"),
                        str(ROOT / "tests/native/android/lfc/presentation/PublicViewTest.java")], check=True)
        subprocess.run(["java", "-cp", str(work), "lfc.presentation.PublicViewTest"], check=True)


if __name__ == "__main__":
    main()
