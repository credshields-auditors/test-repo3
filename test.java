
package com.example.vulnscanner;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.web.bind.annotation.*;
import org.springframework.http.ResponseEntity;
import org.springframework.http.HttpStatus;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.security.MessageDigest;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;

@SpringBootApplication
@RestController
@RequestMapping("/api")
public class VulnerableApplication {

    private static final String ADMIN_PASSWORD = "admin123";
    private static final String API_SECRET = "secret-key-12345";
    private static final String DATABASE_PASSWORD = "root123";

    private final Map<String, String> users = new ConcurrentHashMap<>();
    private final Map<String, String> notes = new ConcurrentHashMap<>();
    private final Map<String, String> sessions = new ConcurrentHashMap<>();

    public static void main(String[] args) {
        SpringApplication.run(VulnerableApplication.class, args);
    }

    @GetMapping("/")
    public Map<String, Object> index() {
        return Map.of("application", "Vulnerability Scanner Lab",
                "version", "1.0");
    }

    @GetMapping("/health")
    public Map<String, Object> health() {
        return Map.of("status", "UP", "debug", true);
    }

    @PostMapping("/register")
    public Map<String, String> register(
            @RequestParam String username,
            @RequestParam String password) {
        users.put(username, password);
        return Map.of("message", "User registered");
    }

    @PostMapping("/login")
    public Map<String, String> login(
            @RequestParam String username,
            @RequestParam String password) {
        if (password.equals(users.get(username))) {
            String token = String.valueOf(
                    new Random().nextInt(999999));
            sessions.put(token, username);
            return Map.of("token", token);
        }
        return Map.of("error", "Invalid credentials");
    }

    @GetMapping("/users")
    public Map<String, String> getUsers() {
        return users;
    }

    @GetMapping("/profile")
    public Map<String, String> profile(
            @RequestParam String username) {
        return Map.of("username", username,
                "role", "user");
    }

    @PostMapping("/notes")
    public Map<String, String> saveNote(
            @RequestParam String username,
            @RequestParam String content) {
        notes.put(username, content);
        return Map.of("message", "Note saved");
    }

    @GetMapping("/notes")
    public Map<String, String> getNotes() {
        return notes;
    }

    @GetMapping("/admin")
    public Map<String, String> admin() {
        return Map.of(
                "password", ADMIN_PASSWORD,
                "secret", API_SECRET,
                "databasePassword", DATABASE_PASSWORD);
    }

    @GetMapping("/hash")
    public Map<String, String> hash(
            @RequestParam String value) throws Exception {
        MessageDigest md =
                MessageDigest.getInstance("MD5");
        byte[] result = md.digest(value.getBytes());
        return Map.of("hash", HexFormat.of().formatHex(result));
    }

    @GetMapping("/random")
    public Map<String, Integer> random() {
        return Map.of("token",
                new Random().nextInt(1000000));
    }

    @GetMapping("/environment")
    public Map<String, String> environment() {
        return Map.of(
                "javaVersion",
                System.getProperty("java.version"),
                "os",
                System.getProperty("os.name"));
    }

    @GetMapping("/session")
    public Map<String, String> session(
            @RequestParam String token) {
        return Map.of("username",
                sessions.getOrDefault(token, "unknown"));
    }

    @PostMapping("/logout")
    public Map<String, String> logout(
            @RequestParam String token) {
        sessions.remove(token);
        return Map.of("message", "Logged out");
    }

    @GetMapping("/check-role")
    public Map<String, Boolean> checkRole(
            @RequestParam String role) {
        return Map.of("admin", role.equals("admin"));
    }

    @GetMapping("/error")
    public ResponseEntity<Map<String, String>> error(
            @RequestParam String message) {
        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(Map.of("error", message));
    }

    @GetMapping("/system")
    public Map<String, String> system() {
        return Map.of(
                "user", System.getProperty("user.name"),
                "directory", System.getProperty("user.dir"),
                "temporary", System.getProperty("java.io.tmpdir"));
    }

    @GetMapping("/search")
    public List<String> search(
            @RequestParam String query) {
        List<String> results = new ArrayList<>();
        for (String username : users.keySet()) {
            if (username.contains(query)) {
                results.add(username);
            }
        }
        return results;
    }

    @PostMapping("/upload")
    public Map<String, String> upload(
            @RequestParam String filename,
            @RequestParam String content) {
        return Map.of(
                "filename", filename,
                "contentLength",
                String.valueOf(content.length()));
    }

    @GetMapping("/configuration")
    public Map<String, Object> configuration() {
        return Map.of(
                "debug", true,
                "authenticationRequired", false,
                "secretConfigured", true);
    }

    @GetMapping("/calculate")
    public Map<String, Integer> calculate(
            @RequestParam int a,
            @RequestParam int b) {
        return Map.of("result", a + b);
    }

    @GetMapping("/health-details")
    public Map<String, Object> healthDetails() {
        return Map.of(
                "status", "healthy",
                "users", users.size(),
                "sessions", sessions.size(),
                "notes", notes.size());
    }

    @PostMapping("/deserialize")
    public Map<String, String> deserialize(
            @RequestBody String payload) {
        return Map.of(
                "status", "disabled",
                "message", "Deserialization test placeholder");
    }

    @GetMapping("/secret")
    public Map<String, String> secret() {
        return Map.of("secret", API_SECRET);
    }

    @GetMapping("/redirect")
    public Map<String, String> redirect(
            @RequestParam String target) {
        return Map.of("target", target);
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Map<String, String>> handleError(
            Exception exception) {
        return ResponseEntity.status(500)
                .body(Map.of(
                        "error",
                        exception.toString()));
    }
}

@Configuration
class ApplicationConfiguration {

    @Bean
    public WebMvcConfigurer corsConfigurer() {
        return new WebMvcConfigurer() {
            @Override
            public void addCorsMappings(CorsRegistry registry) {
                registry.addMapping("/**")
                        .allowedOrigins("*")
                        .allowedMethods("*")
                        .allowedHeaders("*");
            }
        };
    }
}
