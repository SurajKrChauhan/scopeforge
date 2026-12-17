from pathlib import Path


def test_reference_nginx_config_enforces_modern_tls_and_safe_proxy_headers():
    config_path = Path(__file__).parents[1] / "deploy" / "nginx" / "scopeforge.conf"
    config = config_path.read_text(encoding="utf-8")

    assert "ssl_protocols TLSv1.2 TLSv1.3;" in config
    assert "ssl_session_tickets off;" in config
    assert 'add_header Strict-Transport-Security "max-age=31536000" always;' in config
    assert "return 301 https://$host$request_uri;" in config
    assert "proxy_set_header X-Forwarded-Proto https;" in config
    assert "proxy_set_header X-Forwarded-For $remote_addr;" in config
    assert "server 127.0.0.1:8000;" in config
    assert "TLSv1.0" not in config
    assert "TLSv1.1" not in config
    assert "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;" not in config
