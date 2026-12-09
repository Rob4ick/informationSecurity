package lab.infosec.secureapi;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.method.annotation.HandlerMethodValidationException;
import org.springframework.web.server.ResponseStatusException;

@RestController
class ApiController {
    private static final long TOKEN_TTL_SECONDS = 900;
    private static final String USERNAME_CHARACTERS = "[^\\p{Cc}\\p{Cs}]+";
    private final UserRepository users;
    private final PasswordEncoder passwords;
    private final JwtEncoder jwt;
    private final String dummyHash;

    ApiController(UserRepository users, PasswordEncoder passwords, JwtEncoder jwt) {
        this.users = users;
        this.passwords = passwords;
        this.jwt = jwt;
        this.dummyHash = passwords.encode(UUID.randomUUID().toString());
    }

    @PostMapping(path = "/auth/register", consumes = MediaType.APPLICATION_JSON_VALUE)
    @ResponseStatus(HttpStatus.CREATED)
    UserRepository.Profile register(@RequestBody @Valid Registration input) {
        if (!validBcryptInput(input.password())) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
        try {
            return users.insert(input.username(), passwords.encode(input.password()), input.age());
        } catch (DuplicateKeyException duplicate) {
            throw new ResponseStatusException(HttpStatus.CONFLICT, "Username already exists", duplicate);
        }
    }

    @PostMapping(path = "/auth/login", consumes = MediaType.APPLICATION_JSON_VALUE)
    Token login(@RequestBody @Valid Login input) {
        if (!validBcryptInput(input.password())) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
        }
        var account = users.findCredentials(input.username());
        String hash = account.map(UserRepository.Credentials::passwordHash).orElse(dummyHash);
        if (!passwords.matches(input.password(), hash) || account.isEmpty()) {
            throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
        }
        Instant now = Instant.now();
        var claims = JwtClaimsSet.builder()
                .issuer(SecurityConfig.ISSUER)
                .audience(List.of(SecurityConfig.AUDIENCE))
                .subject(Long.toString(account.orElseThrow().id()))
                .issuedAt(now)
                .expiresAt(now.plusSeconds(TOKEN_TTL_SECONDS))
                .build();
        var parameters = JwtEncoderParameters.from(JwsHeader.with(MacAlgorithm.HS256).build(), claims);
        return new Token(jwt.encode(parameters).getTokenValue(), "Bearer", TOKEN_TTL_SECONDS);
    }

    @GetMapping(path = "/api/data", produces = MediaType.APPLICATION_JSON_VALUE)
    List<UserRepository.Profile> list(
            @RequestParam(defaultValue = "0") @Min(0) int page,
            @RequestParam(defaultValue = "20") @Min(1) @Max(100) int size) {
        return users.list(size, (long) page * size);
    }

    @ExceptionHandler({
        HttpMessageNotReadableException.class,
        MethodArgumentNotValidException.class,
        HandlerMethodValidationException.class
    })
    @ResponseStatus(HttpStatus.BAD_REQUEST)
    Map<String, String> invalidInput() {
        return Map.of("error", "invalid_request");
    }

    private static boolean validBcryptInput(String password) {
        return StandardCharsets.UTF_8.newEncoder().canEncode(password)
                && password.getBytes(StandardCharsets.UTF_8).length <= 72;
    }

    record Registration(
            @NotBlank @Size(max = 64) @Pattern(regexp = USERNAME_CHARACTERS) String username,
            @NotBlank @Size(min = 12, max = 72) String password,
            @NotNull @Min(0) @Max(150) Integer age) {}

    record Login(
            @NotBlank @Size(max = 64) @Pattern(regexp = USERNAME_CHARACTERS) String username,
            @NotBlank @Size(max = 72) String password) {}

    record Token(String token, String tokenType, long expiresIn) {}
}
