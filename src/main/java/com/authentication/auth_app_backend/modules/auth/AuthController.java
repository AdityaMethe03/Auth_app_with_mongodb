package com.authentication.auth_app_backend.modules.auth;

import com.authentication.auth_app_backend.modules.auth.dto.LoginRequest;
import com.authentication.auth_app_backend.modules.auth.dto.TokenResponse;
import com.authentication.auth_app_backend.modules.auth.refreshtoken.RefreshToken;
import com.authentication.auth_app_backend.modules.auth.refreshtoken.RefreshTokenRepository;
import com.authentication.auth_app_backend.modules.tenant.TenantRepository;
import com.authentication.auth_app_backend.modules.tenant.enums.TenantStatusEnum;
import com.authentication.auth_app_backend.modules.user.User;
import com.authentication.auth_app_backend.modules.user.UserRepository;
import com.authentication.auth_app_backend.modules.user.UserResponseMapper;
import com.authentication.auth_app_backend.modules.user.dto.UserDto;
import com.authentication.auth_app_backend.modules.user.dto.UserResponseDto;
import com.authentication.auth_app_backend.security.CookieService;
import com.authentication.auth_app_backend.security.JwtService;
import com.authentication.auth_app_backend.security.TenantContext;
import io.jsonwebtoken.JwtException;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import java.time.Instant;
import java.util.*;
import lombok.AllArgsConstructor;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@AllArgsConstructor
@RequestMapping("/api/v1/auth")
public class AuthController {

  private final AuthService authService;
  private final RefreshTokenRepository refreshTokenRepository;

  private final AuthenticationManager authenticationManager;
  private final UserRepository userRepository;
  private final JwtService jwtService;
  private final UserResponseMapper userResponseMapper;
  private final TenantRepository tenantRepository;
  private final CookieService cookieService;

  private final Logger log = LoggerFactory.getLogger(this.getClass());

  @PostMapping("/login")
  public ResponseEntity<TokenResponse> login(
      @Valid @RequestBody LoginRequest loginRequest, HttpServletResponse response) {
    // authenticate
    Authentication authenticate = authenticate(loginRequest);
    String tenantId = TenantContext.getTenantId();
    tenantRepository
        .findByTenantCodeIgnoreCase(tenantId)
        .filter(tenant -> tenant.getStatus() == TenantStatusEnum.ACTIVE)
        .orElseThrow(() -> new BadCredentialsException("Tenant is unavailable."));
    User user =
        userRepository
            .findByTenantIdAndEmail(tenantId, loginRequest.email().trim().toLowerCase())
            .orElseThrow(() -> new BadCredentialsException("Invalid Username or Password."));
    if (!user.isEnabled()) {
      throw new DisabledException("User is not active");
    }

    String jti = UUID.randomUUID().toString();

    var refreshTokenOb =
        RefreshToken.builder() // refresh token object
            .id(UUID.randomUUID().toString())
            .jti(jti)
            .tenantId(tenantId)
            .userId(user.getId())
            .createdAt(new Date())
            .expiresAt(Date.from(Instant.now().plusSeconds(jwtService.getRefreshTtlSeconds())))
            .revoked(false)
            .build();

    // save refresh token INFORMATION
    refreshTokenRepository.save(refreshTokenOb);

    // generate token
    String accessToken = jwtService.generateAccessToken(user);
    String refreshToken = jwtService.generateRefreshToken(user, refreshTokenOb.getJti());

    // use cookie service to attach a refresh token in a cookie
    cookieService.attachRefreshCookie(
        response, refreshToken, (int) jwtService.getRefreshTtlSeconds());
    cookieService.addNoStoreHeaders(response);

    TokenResponse tokenResponse =
        TokenResponse.of(
            accessToken, jwtService.getAccessTtlSeconds(), userResponseMapper.toResponse(user));
    return ResponseEntity.ok(tokenResponse);
  }

  private Authentication authenticate(LoginRequest loginRequest) {
    try {
      return authenticationManager.authenticate(
          new UsernamePasswordAuthenticationToken(loginRequest.email(), loginRequest.password()));
    } catch (AuthenticationException exception) {
      throw new BadCredentialsException("Authentication failed!");
    }
  }

  // Api to renew access and refresh token
  @PostMapping("/refresh")
  public ResponseEntity<TokenResponse> refreshToken(
      HttpServletRequest request, HttpServletResponse response) {

    // This method will read the refresh token from the request header or body
    String refreshToken =
        readRefreshTokenFromCookie(request)
            .orElseThrow(() -> new BadCredentialsException("Refresh token is missing."));

    if (!jwtService.isRefreshToken(refreshToken)) {
      throw new BadCredentialsException("Invalid Refresh Token Type.");
    }

    String jti = jwtService.getJti(refreshToken);
    String userId = jwtService.getUserId(refreshToken);
    String tokenTenantId = jwtService.getTenantId(refreshToken);
    if (!TenantContext.getTenantId().equals(tokenTenantId)) {
      throw new BadCredentialsException("Refresh token tenant does not match request tenant.");
    }
    tenantRepository
        .findByTenantCodeIgnoreCase(tokenTenantId)
        .filter(tenant -> tenant.getStatus() == TenantStatusEnum.ACTIVE)
        .orElseThrow(() -> new BadCredentialsException("Tenant is unavailable."));
    RefreshToken storedRefreshToken =
        refreshTokenRepository
            .findByTenantIdAndJti(tokenTenantId, jti)
            .orElseThrow(() -> new BadCredentialsException("Refresh Token not recognized."));
    if (!storedRefreshToken.getUserId().equals(userId)) {
      throw new BadCredentialsException("Refresh token user does not match.");
    }

    User storedUser =
        userRepository
            .findByTenantIdAndId(tokenTenantId, storedRefreshToken.getUserId())
            .orElseThrow(() -> new BadCredentialsException("User not found."));

    if (!storedUser.isEnabled()) {
      throw new BadCredentialsException("User is not active.");
    }

    if (storedRefreshToken.isRevoked()) {
      throw new BadCredentialsException("Refresh Token Expired or Revoked");
    }

    if (storedRefreshToken.getExpiresAt().before(new Date())) {
      throw new BadCredentialsException("Refresh Token Expired.");
    }

    // Rotate refresh token
    storedRefreshToken.setRevoked(true);
    String newJti = UUID.randomUUID().toString();
    storedRefreshToken.setReplacedByToken(newJti);
    refreshTokenRepository.save(storedRefreshToken);

    var newRefreshTokenOb =
        RefreshToken.builder()
            .id(UUID.randomUUID().toString())
            .jti(newJti)
            .tenantId(tokenTenantId)
            .userId(storedUser.getId())
            .createdAt(new Date())
            .expiresAt(Date.from(Instant.now().plusSeconds(jwtService.getRefreshTtlSeconds())))
            .revoked(false)
            .build();

    refreshTokenRepository.save(newRefreshTokenOb);
    String newAccessToken = jwtService.generateAccessToken(storedUser);
    String newRefreshToken =
        jwtService.generateRefreshToken(storedUser, newRefreshTokenOb.getJti());

    cookieService.attachRefreshCookie(
        response, newRefreshToken, (int) jwtService.getRefreshTtlSeconds());
    cookieService.addNoStoreHeaders(response);
    return ResponseEntity.ok(
        TokenResponse.of(
            newAccessToken,
            jwtService.getAccessTtlSeconds(),
            userResponseMapper.toResponse(storedUser)));
  }

  @PostMapping("/logout")
  public ResponseEntity<Void> logout(HttpServletRequest request, HttpServletResponse response) {
    readRefreshTokenFromCookie(request)
        .ifPresent(
            token -> {
              try {
                if (jwtService.isRefreshToken(token)) {
                  String jti = jwtService.getJti(token);
                  String tokenTenantId = jwtService.getTenantId(token);
                  if (TenantContext.getTenantId().equals(tokenTenantId)) {
                    refreshTokenRepository
                        .findByTenantIdAndJti(tokenTenantId, jti)
                        .ifPresent(
                            rt -> {
                              rt.setRevoked(true);
                              refreshTokenRepository.save(rt);
                            });
                  }
                }
              } catch (JwtException ignored) {
              }
            });

    // Use CookieUtil (same behavior)
    cookieService.clearRefreshCookie(response);
    cookieService.addNoStoreHeaders(response);
    SecurityContextHolder.clearContext();
    return ResponseEntity.status(HttpStatus.NO_CONTENT).build();
  }

  private Optional<String> readRefreshTokenFromCookie(HttpServletRequest request) {
    // 1. prefer reading the refresh token from a cookie
    if (request.getCookies() != null) {
      return Arrays.stream(request.getCookies())
          .filter((Cookie c) -> cookieService.getRefreshTokenCookieName().equals(c.getName()))
          .map(Cookie::getValue)
          .filter((String v) -> !v.isBlank())
          .findFirst();
    }

    return Optional.empty();
  }

  @PostMapping("/register")
  public ResponseEntity<UserResponseDto> registerUser(@RequestBody UserDto userDto) {
    userDto.setId(UUID.randomUUID().toString());
    return ResponseEntity.status(HttpStatus.CREATED).body(authService.registerUser(userDto));
  }

  @PostMapping("/logout/all")
  public ResponseEntity<Void> logoutAllSessions(
      HttpServletRequest request, HttpServletResponse response) {
    String tokenOwner =
        readRefreshTokenFromCookie(request)
            .map(
                token -> {
                  try {
                    if (jwtService.isRefreshToken(token)) {
                      String jti = jwtService.getJti(token);
                      String tokenTenantId = jwtService.getTenantId(token);
                      if (!TenantContext.getTenantId().equals(tokenTenantId)) return "";
                      refreshTokenRepository
                          .findByTenantIdAndJti(tokenTenantId, jti)
                          .ifPresent(
                              rt -> {
                                rt.setRevoked(true);
                                refreshTokenRepository.save(rt);
                              });
                      return tokenTenantId + "|" + jwtService.getUserId(token);
                    }
                  } catch (JwtException ignored) {
                  }
                  return "";
                })
            .orElse("");

    log.info("Refresh-token owner found: {}", !tokenOwner.isBlank());

    if (tokenOwner.isBlank()) {
      throw new IllegalArgumentException("User not identified.");
    }

    String[] ownerParts = tokenOwner.split("\\|", 2);
    authService.revokeAllUserSessions(ownerParts[0], ownerParts[1]);

    // Use CookieUtil (same behavior)
    cookieService.clearRefreshCookie(response);
    cookieService.addNoStoreHeaders(response);
    SecurityContextHolder.clearContext();

    return ResponseEntity.status(HttpStatus.NO_CONTENT).build();
  }
}
