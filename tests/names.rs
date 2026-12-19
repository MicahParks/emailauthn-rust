use emailauthn::{parse_session_name, parse_user_name, session_name, user_name};

struct Names {
    project: String,
    user: String,
    session: String,
    user_name: String,
    session_name: String,
    invalid_user_names: Vec<String>,
    invalid_session_names: Vec<String>,
}

fn names() -> Names {
    let vectors: serde_json::Value =
        serde_json::from_str(include_str!("vectors.json")).expect("vectors");
    let names = &vectors["names"];
    let text = |name: &str| names[name].as_str().expect("a string").to_owned();
    let list = |name: &str| serde_json::from_value(names[name].clone()).expect("a list");
    Names {
        project: text("project"),
        user: text("user"),
        session: text("session"),
        user_name: text("userName"),
        session_name: text("sessionName"),
        invalid_user_names: list("invalidUserNames"),
        invalid_session_names: list("invalidSessionNames"),
    }
}

#[test]
fn builds_and_parses_user_names() {
    let n = names();
    assert_eq!(user_name(&n.project, &n.user), n.user_name);
    assert_eq!(
        parse_user_name(&n.user_name),
        Some((n.project.as_str(), n.user.as_str()))
    );
}

#[test]
fn builds_and_parses_session_names() {
    let n = names();
    assert_eq!(
        session_name(&n.project, &n.user, &n.session),
        n.session_name
    );
    assert_eq!(
        parse_session_name(&n.session_name),
        Some((n.project.as_str(), n.user.as_str(), n.session.as_str()))
    );
}

#[test]
fn refuses_what_the_server_refuses() {
    let n = names();
    assert!(!n.invalid_user_names.is_empty());
    assert!(!n.invalid_session_names.is_empty());
    for name in &n.invalid_user_names {
        assert_eq!(parse_user_name(name), None, "{name:?}");
    }
    for name in &n.invalid_session_names {
        assert_eq!(parse_session_name(name), None, "{name:?}");
    }
}
