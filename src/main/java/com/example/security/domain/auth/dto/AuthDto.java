package com.example.security.domain.auth.dto;

import com.example.security.domain.user.entity.Role;
import com.example.security.domain.user.entity.User;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;

// ─── 회원가입 요청 ──────────────────────────────────────────────────────────

class SignupRequest {

    @Getter
    @NoArgsConstructor
    @AllArgsConstructor
    public static class Request {

        @Email(message = "올바른 이메일 형식이 아닙니다.")
        @NotBlank(message = "이메일은 필수입니다.")
        private String email;

        @NotBlank(message = "비밀번호는 필수입니다.")
        @Size(min = 8, message = "비밀번호는 최소 8자 이상이어야 합니다.")
        private String password;

        @NotBlank(message = "이름은 필수입니다.")
        private String name;

        public User toEntity(String encodedPassword) {
            return User.builder()
                    .email(email)
                    .password(encodedPassword)
                    .name(name)
                    .role(Role.USER)
                    .build();
        }
    }

    @Getter
    @Builder
    @AllArgsConstructor
    @NoArgsConstructor
    public static class Response {
        private Long id;
        private String email;
        private String name;
        private String role;

        public static Response from(User user) {
            return Response.builder()
                    .id(user.getId())
                    .email(user.getEmail())
                    .name(user.getName())
                    .role(user.getRole().name())
                    .build();
        }
    }
}

// ─── 로그인 요청 ────────────────────────────────────────────────────────────

class LoginRequest {

    @Getter
    @NoArgsConstructor
    @AllArgsConstructor
    public static class Request {
        @Email
        @NotBlank
        private String email;

        @NotBlank
        private String password;
    }
}

// ─── 토큰 응답 ──────────────────────────────────────────────────────────────

class TokenResponse {

    @Getter
    @Builder
    @AllArgsConstructor
    @NoArgsConstructor
    public static class Response {
        private String accessToken;
        private String refreshToken;
        private String tokenType;

        public static Response of(String accessToken, String refreshToken) {
            return Response.builder()
                    .accessToken(accessToken)
                    .refreshToken(refreshToken)
                    .tokenType("Bearer")
                    .build();
        }
    }
}

// ─── 토큰 재발급 요청 ───────────────────────────────────────────────────────

class ReissueRequest {

    @Getter
    @NoArgsConstructor
    @AllArgsConstructor
    public static class Request {
        @NotBlank(message = "Refresh Token은 필수입니다.")
        private String refreshToken;
    }
}
