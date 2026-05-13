package com.example.security.domain.auth.service;

import com.example.security.domain.user.entity.RefreshToken;
import com.example.security.domain.user.entity.Role;
import com.example.security.domain.user.entity.User;
import com.example.security.domain.user.repository.RefreshTokenRepository;
import com.example.security.domain.user.repository.UserRepository;
import com.example.security.global.jwt.JwtTokenProvider;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
@RequiredArgsConstructor
public class AuthService {

    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JwtTokenProvider jwtTokenProvider;

    // ─── 회원가입 ──────────────────────────────────────────────────────

    @Transactional
    public User signup(String email, String password, String name) {
        if (userRepository.existsByEmail(email)) {
            throw new IllegalArgumentException("이미 사용 중인 이메일입니다: " + email);
        }

        User user = User.builder()
                .email(email)
                .password(passwordEncoder.encode(password))
                .name(name)
                .role(Role.USER)   // ← role 누락 수정
                .build();

        return userRepository.save(user);
    }

    // ─── 로그인 ────────────────────────────────────────────────────────

    @Transactional
    public TokenResult login(String email, String password) {
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(email, password));

        String accessToken  = jwtTokenProvider.generateAccessToken(authentication);
        String refreshToken = jwtTokenProvider.generateRefreshToken(email);

        refreshTokenRepository.findByEmail(email)
                .ifPresentOrElse(
                        rt -> rt.updateToken(refreshToken),
                        () -> refreshTokenRepository.save(
                                RefreshToken.builder()
                                        .email(email)
                                        .token(refreshToken)
                                        .build())
                );

        return new TokenResult(accessToken, refreshToken);
    }

    // ─── Access Token 재발급 ───────────────────────────────────────────

    @Transactional
    public TokenResult reissue(String refreshToken) {
        if (!jwtTokenProvider.validateToken(refreshToken)) {
            throw new IllegalArgumentException("유효하지 않은 Refresh Token입니다.");
        }

        String email = jwtTokenProvider.getEmailFromToken(refreshToken);
        RefreshToken savedToken = refreshTokenRepository.findByEmail(email)
                .orElseThrow(() -> new IllegalArgumentException("로그아웃된 사용자입니다."));

        if (!savedToken.getToken().equals(refreshToken)) {
            throw new IllegalArgumentException("Refresh Token 정보가 일치하지 않습니다.");
        }

        User user = userRepository.findByEmail(email)
                .orElseThrow(() -> new IllegalArgumentException("존재하지 않는 사용자입니다."));

        Authentication authentication = new UsernamePasswordAuthenticationToken(
                user, null, user.getAuthorities());

        String newAccessToken  = jwtTokenProvider.generateAccessToken(authentication);
        String newRefreshToken = jwtTokenProvider.generateRefreshToken(email);

        savedToken.updateToken(newRefreshToken);

        return new TokenResult(newAccessToken, newRefreshToken);
    }

    // ─── 로그아웃 ──────────────────────────────────────────────────────

    @Transactional
    public void logout(String email) {
        refreshTokenRepository.deleteByEmail(email);
    }

    public record TokenResult(String accessToken, String refreshToken) {}
}