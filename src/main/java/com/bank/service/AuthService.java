package com.bank.service;

import java.util.List;

import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import com.bank.dto.LoginRequest;
import com.bank.dto.RefreshTokenRequest;
import com.bank.dto.RegisterRequest;
import com.bank.dto.TokenResponse;
import com.bank.model.Role;
import com.bank.model.User;
import com.bank.repository.UserRepository;
import com.bank.security.JwtTokenProvider;

@Service
public class AuthService {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuthenticationManager authenticationManager;
    private final JwtTokenProvider jwtTokenProvider;

    public AuthService(UserRepository userRepository, PasswordEncoder passwordEncoder,
                       AuthenticationManager authenticationManager, JwtTokenProvider jwtTokenProvider) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.authenticationManager = authenticationManager;
        this.jwtTokenProvider = jwtTokenProvider;
    }

    @Transactional
    public TokenResponse register(RegisterRequest request) {
        if (userRepository.existsByUsername(request.getUsername())) {
            throw new RuntimeException("Username already taken");
        }

        Role role;
        try {
            role = Role.valueOf(request.getRole().toUpperCase());
        } catch (IllegalArgumentException e) {
            throw new RuntimeException("Invalid role. Use: CUSTOMER, EMPLOYEE, MANAGER, ADMIN");
        }

        User user = new User(request.getUsername(), passwordEncoder.encode(request.getPassword()), role);
        userRepository.save(user);

        String accessToken = jwtTokenProvider.generateAccessToken(user.getUsername(),
                List.of("ROLE_" + user.getRole().name()));
        String refreshToken = jwtTokenProvider.generateRefreshToken(user.getUsername());
        long expiresIn = jwtTokenProvider.getExpiryTime(accessToken);

        return new TokenResponse(accessToken, refreshToken, expiresIn, user.getUsername(), user.getRole().name());
    }

    public TokenResponse login(LoginRequest request) {
        authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(request.getUsername(), request.getPassword()));

        User user = userRepository.findByUsername(request.getUsername())
                .orElseThrow(() -> new RuntimeException("User not found"));

        String accessToken = jwtTokenProvider.generateAccessToken(user.getUsername(),
                List.of("ROLE_" + user.getRole().name()));
        String refreshToken = jwtTokenProvider.generateRefreshToken(user.getUsername());
        long expiresIn = jwtTokenProvider.getExpiryTime(accessToken);

        return new TokenResponse(accessToken, refreshToken, expiresIn, user.getUsername(), user.getRole().name());
    }

    public TokenResponse refreshToken(RefreshTokenRequest request) {
        String refreshToken = request.getRefreshToken();

        // Validate refresh token
        if (!jwtTokenProvider.validateToken(refreshToken)) {
            throw new RuntimeException("Invalid or expired refresh token");
        }

        // Must be a refresh token
        if (!jwtTokenProvider.isRefreshToken(refreshToken)) {
            throw new RuntimeException("Not a refresh token");
        }

        // Get username and generate new tokens
        String username = jwtTokenProvider.getUsername(refreshToken);
        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new RuntimeException("User not found"));

        String newAccessToken = jwtTokenProvider.generateAccessToken(user.getUsername(),
                List.of("ROLE_" + user.getRole().name()));
        String newRefreshToken = jwtTokenProvider.generateRefreshToken(user.getUsername());
        long expiresIn = jwtTokenProvider.getExpiryTime(newAccessToken);

        return new TokenResponse(newAccessToken, newRefreshToken, expiresIn, user.getUsername(), user.getRole().name());
    }
}