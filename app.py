"""漏洞预警站点入口：初始化数据库、可选启动同步调度线程并运行 HTTP 服务。"""

from __future__ import annotations

import argparse
import logging
import os
import threading
from http.server import ThreadingHTTPServer

from vulnalert import db
from vulnalert.config import Config
from vulnalert.server import make_handler

logger = logging.getLogger("vulnalert.app")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="VulnAlert HTTP server")
    parser.add_argument(
        "--host", default=None, help="bind host (default: config host)"
    )
    parser.add_argument(
        "--port", type=int, default=None, help="bind port (default: config port)"
    )
    parser.add_argument(
        "--db",
        default=None,
        help="SQLite database path (default: config db_path)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    args = build_parser().parse_args(argv)
    config = Config.load()
    if args.host is not None:
        config.host = args.host
    if args.port is not None:
        config.port = args.port
    if args.db is not None:
        config.db_path = os.path.abspath(args.db)

    db_path = config.db_path
    parent = os.path.dirname(os.path.abspath(db_path))
    if parent:
        os.makedirs(parent, exist_ok=True)

    conn = db.connect(db_path)
    try:
        db.init_db(conn)
    finally:
        conn.close()

    stop_event = threading.Event()
    if config.sync_enabled:
        try:
            from vulnalert.sync import start_scheduler
        except ImportError:
            logger.info(
                "vulnalert.sync 尚不可用，跳过后台同步调度线程"
            )
        else:
            try:
                thread = start_scheduler(config, stop_event)
                if thread is None:
                    logger.info("同步调度线程未启动（可能被禁用）")
                else:
                    logger.info("同步调度线程已启动")
            except Exception:
                logger.exception("启动同步调度线程失败，HTTP 服务继续运行")
    else:
        logger.info("配置已禁用同步调度线程")

    httpd = ThreadingHTTPServer(
        (config.host, config.port), make_handler(config, db_path)
    )
    try:
        logger.info("Listening on http://%s:%s", config.host, config.port)
        httpd.serve_forever()
    except KeyboardInterrupt:
        logger.info("收到中断信号，正在停止")
    finally:
        stop_event.set()
        httpd.server_close()
    return 0


if __name__ == "__main__":
    main()
