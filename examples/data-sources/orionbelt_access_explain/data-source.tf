data "orionbelt_access_explain" "alice_web" {
  machine     = "web-01"
  user        = "alice"
  access_type = "ssh"
  remote_user = "deploy"
}

check "alice_can_reach_web" {
  assert {
    condition     = data.orionbelt_access_explain.alice_web.allowed
    error_message = "alice cannot reach web-01 as deploy: ${data.orionbelt_access_explain.alice_web.summary}"
  }
}
