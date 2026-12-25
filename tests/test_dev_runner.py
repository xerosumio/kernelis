import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "collectors"))

import processes as pr  # noqa: E402
from common import Metrics  # noqa: E402
from test_processes import BTIME, fake_exe, fake_proc  # noqa: E402


def test_dev_runner_matches():
    r = pr.dev_runner
    assert r(["sh", "-c", "tsx watch src/server.ts"]) == "tsx watch"
    assert r(["node", "/srv/app/node_modules/tsx/dist/cli.mjs", "watch", "src/server.ts"]) == "tsx watch"
    assert r(["node", "/srv/app/node_modules/.bin/nodemon", "server.js"]) == "nodemon"
    assert r(["node", "/srv/app/node_modules/ts-node-dev/lib/bin.js", "src/index.ts"]) == "ts-node-dev"
    assert r(["node", "/srv/web/node_modules/next/dist/bin/next", "dev", "-p", "3000"]) == "next dev"
    assert r(["node", "/srv/web/node_modules/vite/bin/vite.js", "--host"]) == "vite"
    assert r(["node", "/srv/web/node_modules/.bin/vite"]) == "vite"
    assert r(["nuxt", "dev"]) == "nuxt dev"
    assert r(["node", "/srv/w/node_modules/react-scripts/scripts/start.js"]) == "react-scripts start"
    assert r(["node", "/srv/w/node_modules/.bin/webpack-dev-server"]) == "webpack serve"
    assert r(["node", "/srv/w/node_modules/.bin/webpack", "serve", "--mode", "development"]) == "webpack serve"
    assert r(["node", "/usr/bin/ng", "serve"]) == "ng serve"
    assert r(["python3", "-m", "flask", "run", "--debug"]) == "flask --debug"
    assert r(["python3", "-m", "uvicorn", "app:app", "--reload"]) == "uvicorn --reload"
    assert r(["php", "artisan", "serve"]) == "php artisan serve"
    assert r(["python", "manage.py", "runserver", "0.0.0.0:8000"]) == "manage.py runserver"


def test_dev_runner_no_false_positives():
    r = pr.dev_runner
    assert r(["node", "/srv/app/node_modules/.bin/vite", "build"]) == ""
    assert r(["node", "/srv/app/node_modules/.bin/vite", "preview"]) == ""
    assert r(["node", "/srv/web/node_modules/next/dist/bin/next", "start"]) == ""
    assert r(["tsx", "src/server.ts"]) == ""
    assert r(["node", "dist/server.js"]) == ""
    assert r(["python3", "-m", "flask", "run"]) == ""
    assert r(["python3", "-m", "uvicorn", "app:app", "--workers", "4"]) == ""
    assert r(["/opt/vite-server/bin/app"]) == ""
    assert r(["vim", "vite.config.ts"]) == ""
    assert r(["grep", "-r", "nodemon", "/srv"]) == ""
    assert r([]) == ""


def test_collect_one_line_per_runner(tmp_path, monkeypatch):
    # pm2 -> sh -c "tsx watch ..." -> node tsx watch: one metric, named by the program that is not the shell
    monkeypatch.setattr(pr, "_exe", fake_exe)
    root = str(tmp_path / "p")
    node = "/usr/bin/node"
    fake_proc(root, {
        10: ("sh", "/usr/bin/dash", ["sh", "-c", "tsx watch src/server.ts"], 0, 0, 10, 0, 0, ""),
        11: ("node", node, ["node", "/srv/api/node_modules/tsx/dist/cli.mjs", "watch", "src/server.ts"], 0, 0, 20, 0, 0, ""),
        12: ("node", node, ["node", "/srv/api/dist/worker.js"], 0, 0, 30, 0, 0, ""),
    })
    m = Metrics()
    pr.collect({}, m, {}, proc=root, now=BTIME + 10_000, names={}, run=lambda a: "")
    lines = [l for l in m.render().splitlines() if l.startswith("axioryn_dev_runner{")]
    assert len(lines) == 1
    assert 'runner="tsx watch"' in lines[0] and 'process="node tsx"' in lines[0] and lines[0].endswith(" 2")
