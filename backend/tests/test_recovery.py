from app.routes import recovery


def test_recovery(client, monkeypatch):
    sent = []
    monkeypatch.setenv("RESET_FROM_EMAIL", "sender@example.com")
    monkeypatch.setenv("BREVO_API_KEY", "fake")
    monkeypatch.setattr(recovery, "deliver", lambda email, code: sent.append(code))
    address = {"email": "recovery@example.com"}
    auth = {**address, "password": "TestPass1!"}
    base = "/api/auth/"
    def post(action, **params):
        return client.post(base+"recovery/"+action, json={**address, **params})
    unknown = post("request", email="unknown@example.com")
    assert unknown.status_code == 200
    assert not sent
    assert client.post(base+"register", json={**auth, "full_name":"Test User"}).status_code == 201
    token = client.post(base+"login", json=auth).json()["access_token"]
    assert post("request").status_code == 200
    assert post("request").json() == unknown.json()
    assert len(sent) == 1
    code = sent.pop()
    assert post("verify", code=str((int(code)+1)%1000000).zfill(6)).status_code == 400
    ticket = post("verify", code=code).json()["ticket"]
    assert post("verify", code=code).status_code == 400
    payload = dict(password="NewPass1!", confirm_password="NewPass1!", ticket=ticket)
    assert post("reset", **dict(payload, ticket="x"*43)).status_code == 400
    assert post("reset", **dict(payload, confirm_password="BadPass1!")).status_code == 400
    assert post("reset", **payload).status_code == 200
    assert post("reset", **payload).status_code == 400
    assert client.get(base+"me",headers={"Authorization":"Bearer "+token}).status_code == 401
    assert client.post(base+"login",json=auth).status_code == 401
    assert client.post(base+"login",json={**address,"password":"NewPass1!"}).status_code == 200
    now = recovery.time.time()
    monkeypatch.setattr(recovery, "time", type("Clock", (), {"time":lambda: now}))
    now += 61
    post("request")
    code = sent.pop()
    for _ in range(5):
        assert post("verify",code=str((int(code)+1)%1000000).zfill(6)).status_code == 400
    assert post("verify",code=code).status_code == 400
    now += 61
    post("request")
    now += 601
    assert post("verify",code=sent.pop()).status_code == 400

def test_provider_failure(client, monkeypatch):
    monkeypatch.setenv("RESET_FROM_EMAIL", "sender@example.com")
    monkeypatch.setenv("BREVO_API_KEY", "fake")
    address = {"email": "delivery@example.com"}
    client.post("/api/auth/register", json={**address, "full_name": "Test User", "password": "TestPass1!"})

    def offline(*args, **kwargs):
        raise OSError("offline")

    monkeypatch.setattr(recovery, "urlopen", offline)
    endpoint = "/api/auth/recovery/request"
    assert client.post(endpoint, json=address).json() == {"accepted": True}
    monkeypatch.setattr(recovery, "deliver", lambda *args: None)
    assert client.post(endpoint, json=address).status_code == 200
