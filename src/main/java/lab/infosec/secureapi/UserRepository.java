package lab.infosec.secureapi;

import java.util.List;
import java.util.Optional;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Repository;
import org.springframework.web.util.HtmlUtils;

@Repository
class UserRepository {
    private static final RowMapper<Profile> PROFILE = (row, number) -> new Profile(
            row.getLong("id"), HtmlUtils.htmlEscape(row.getString("username")), row.getInt("age"));

    private final JdbcTemplate jdbc;

    UserRepository(JdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    Profile insert(String username, String passwordHash, int age) {
        return jdbc.queryForObject("""
                INSERT INTO app_users (username, password_hash, age) VALUES (?, ?, ?)
                RETURNING id, username, age
                """, PROFILE, username, passwordHash, age);
    }

    Optional<Credentials> findCredentials(String username) {
        return jdbc.query("""
                SELECT id, password_hash FROM app_users WHERE username = ?
                """, (row, number) -> new Credentials(row.getLong("id"), row.getString("password_hash")),
                username).stream().findFirst();
    }

    List<Profile> list(int size, long offset) {
        return jdbc.query("""
                SELECT id, username, age FROM app_users ORDER BY id LIMIT ? OFFSET ?
                """, PROFILE, size, offset);
    }

    record Profile(long id, String username, int age) {}

    record Credentials(long id, String passwordHash) {}
}
