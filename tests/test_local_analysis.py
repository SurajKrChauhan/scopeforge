from app.modules.local_analysis import analyze_password, parse_email_headers

def test_password_empty_and_strength():
    assert analyze_password("")["strength"] == "empty"
    assert analyze_password("abc")["score"] < analyze_password("Longer-Sample-Password-2026!")["score"]

def test_password_does_not_return_input():
    secret="Example-Only-Password-123!"
    result=analyze_password(secret)
    assert secret not in str(result)

def test_parse_email_headers():
    result=parse_email_headers("From: sender@example.com\nSubject: Test\nReceived: by mx.example.net\nAuthentication-Results: mx; spf=pass\n\n")
    assert result["headers"]["from"] == "sender@example.com"
    assert result["received_count"] == 1
    assert "spf=pass" in result["authentication_results"][0]
