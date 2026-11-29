package com.authentication.auth_app_backend.security;

import jakarta.servlet.http.HttpServletResponse;
import lombok.Getter;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.stereotype.Service;

@Service
@Getter
public class CookieService {

  private final String refreshTokenCookieName;
  private final boolean cookieSecure;
  private final String cookieDomain;
  private final String cookieSameSite;

  public CookieService(
      @Value("${security.jwt.refresh-token-cookie-name}") String refreshTokenCookieName,
      @Value("${security.jwt.cookie-secure}") boolean cookieSecure,
      @Value("${security.jwt.cookie-domain}") String cookieDomain,
      @Value("${security.jwt.cookie-same-site}") String cookieSameSite) {
    this.refreshTokenCookieName = refreshTokenCookieName;
    this.cookieSecure = cookieSecure;
    this.cookieDomain = cookieDomain;
    this.cookieSameSite = cookieSameSite;
  }

  public void attachRefreshCookie(HttpServletResponse response, String value, int maxAge) {
    var builder =
        ResponseCookie.from(refreshTokenCookieName, value)
            .maxAge(maxAge)
            .httpOnly(true)
            .secure(cookieSecure)
            .path("/")
            .sameSite(cookieSameSite);
    if (cookieDomain != null && !cookieDomain.isBlank()) builder.domain(cookieDomain);
    response.addHeader(HttpHeaders.SET_COOKIE, builder.build().toString());
  }

  public void clearRefreshCookie(HttpServletResponse response) {
    var builder =
        ResponseCookie.from(refreshTokenCookieName, "")
            .maxAge(0)
            .httpOnly(true)
            .secure(cookieSecure)
            .path("/")
            .sameSite(cookieSameSite);
    if (cookieDomain != null && !cookieDomain.isBlank()) builder.domain(cookieDomain);
    response.addHeader(HttpHeaders.SET_COOKIE, builder.build().toString());
  }

  public void addNoStoreHeaders(HttpServletResponse response) {
    response.setHeader("Cache-Control", "no-store");
    response.setHeader("Pragma", "no-cache");
  }
}
