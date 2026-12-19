pub fn user_name(project: &str, user: &str) -> String {
    format!("projects/{project}/users/{user}")
}

pub fn session_name(project: &str, user: &str, session: &str) -> String {
    format!("projects/{project}/users/{user}/sessions/{session}")
}

pub fn parse_user_name(name: &str) -> Option<(&str, &str)> {
    match parse("projects/{project}/users/{user}", name)?.as_slice() {
        [project, user] => Some((project, user)),
        _ => None,
    }
}

pub fn parse_session_name(name: &str) -> Option<(&str, &str, &str)> {
    match parse("projects/{project}/users/{user}/sessions/{session}", name)?.as_slice() {
        [project, user, session] => Some((project, user, session)),
        _ => None,
    }
}

fn parse<'a>(pattern: &str, name: &'a str) -> Option<Vec<&'a str>> {
    let want: Vec<&str> = pattern.split('/').collect();
    let got: Vec<&str> = name.split('/').collect();
    if want.len() != got.len() {
        return None;
    }
    let mut ids = Vec::new();
    for (segment, value) in want.into_iter().zip(got) {
        if segment.starts_with('{') {
            if !is_uuid(value) {
                return None;
            }
            ids.push(value);
        } else if segment != value {
            return None;
        }
    }
    Some(ids)
}

fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && value
            .bytes()
            .enumerate()
            .all(|(offset, byte)| match offset {
                8 | 13 | 18 | 23 => byte == b'-',
                _ => matches!(byte, b'0'..=b'9' | b'a'..=b'f'),
            })
}
