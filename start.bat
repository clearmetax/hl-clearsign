@echo off
setlocal
chcp 65001 >nul
set PYTHONIOENCODING=utf-8
cd /d "%~dp0"
echo hl-clearsign: tests (Python vs official SDK, TypeScript parity, ERC-8499 vectors) + demo
echo.

where docker >nul 2>nul
if %errorlevel%==0 (
  docker info >nul 2>nul
  if not errorlevel 1 (
    echo [Docker] building image...
    docker build -t hl-clearsign . || goto :fail
    docker run --rm hl-clearsign || goto :fail
    goto :done
  )
  echo Docker is installed but not running. Falling back to local Python + Node.
)

where python >nul 2>nul || (echo Python 3.10+ not found. Install it or start Docker Desktop. & goto :fail)
where npm >nul 2>nul || (echo Node.js 22+ not found. Install it or start Docker Desktop. & goto :fail)
where git >nul 2>nul || (echo Git not found ^(needed to install the pinned Hyperliquid SDK^). & goto :fail)

if not exist .venv (
  echo [Local] creating Python environment...
  python -m venv .venv || goto :fail
)
call .venv\Scripts\activate.bat
python -m pip install -q -r python\requirements-test.txt || goto :fail

pushd ts
if not exist node_modules (call npm ci --no-audit --no-fund || goto :failpop)
call npm run build || goto :failpop
echo.
echo == TypeScript (parity + PQ vectors) ==
call npm test || goto :failpop
popd

pushd python
echo.
echo == Python (vs official SDK) ==
python -m pytest -q tests -p no:cacheprovider || goto :failpop
echo.
echo == Demo ==
python -m hl_clearsign demo
popd
goto :done

:failpop
popd
:fail
echo.
echo FAILED - see the output above.
pause
exit /b 1

:done
echo.
echo All checks passed.
pause
