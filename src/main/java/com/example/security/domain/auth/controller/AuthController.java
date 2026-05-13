package com.example.security.domain.auth.controller;

import com.example.security.domain.auth.service.AuthService;
import com.example.security.domain.user.entity.User;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

@RestController
@RequestMapping("/api/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;

    // ─── 회원가입 POST /api/auth/signup ───────────────────────────────

    @PostMapping("/signup")
    public ResponseEntity<?> signup(@Valid @RequestBody SignupRequest request) {
        User user = authService.signup(request.getEmail(), request.getPassword(), request.getName());
        return ResponseEntity.ok(Map.of(
                "message", "회원가입 성공",
                "email", user.getEmail(),
                "name", user.getName()
        ));
    }

    // ─── 로그인 POST /api/auth/login ──────────────────────────────────

    @PostMapping("/login")
    public ResponseEntity<?> login(@Valid @RequestBody LoginRequest request) {
        AuthService.TokenResult result = authService.login(request.getEmail(), request.getPassword());
        return ResponseEntity.ok(Map.of(
                "accessToken",  result.accessToken(),
                "refreshToken", result.refreshToken(),
                "tokenType",    "Bearer"
        ));
    }

    // ─── 토큰 재발급 POST /api/auth/reissue ──────────────────────────

    @PostMapping("/reissue")
    public ResponseEntity<?> reissue(@Valid @RequestBody ReissueRequest request) {
        AuthService.TokenResult result = authService.reissue(request.getRefreshToken());
        return ResponseEntity.ok(Map.of(
                "accessToken",  result.accessToken(),
                "refreshToken", result.refreshToken(),
                "tokenType",    "Bearer"
        ));
    }

    // ─── 로그아웃 POST /api/auth/logout ──────────────────────────────

    @PostMapping("/logout")
    public ResponseEntity<?> logout(@AuthenticationPrincipal UserDetails userDetails) {
        authService.logout(userDetails.getUsername());
        return ResponseEntity.ok(Map.of("message", "로그아웃 성공"));
    }

    // ─── 내부 Request DTO ─────────────────────────────────────────────

    @Getter @NoArgsConstructor @AllArgsConstructor
    static class SignupRequest {
        @Email @NotBlank private String email;
        @NotBlank @Size(min = 8) private String password;
        @NotBlank private String name;
    }

    @Getter @NoArgsConstructor @AllArgsConstructor
    static class LoginRequest {
        @Email @NotBlank private String email;
        @NotBlank private String password;
    }

    @Getter @NoArgsConstructor @AllArgsConstructor
    static class ReissueRequest {
        @NotBlank private String refreshToken;
    }
}
