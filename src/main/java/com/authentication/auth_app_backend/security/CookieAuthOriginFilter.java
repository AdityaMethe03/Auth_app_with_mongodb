package com.authentication.auth_app_backend.security;

import com.authentication.auth_app_backend.common.dtos.ApiErrorDto;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.net.URI;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

/** Checks browser origins on endpoints that authenticate requests with the refresh cookie. */
@Component
@RequiredArgsConstructor
public class CookieAuthOriginFilter extends OncePerRequestFilter {

  private final ObjectMapper objectMapper;

  @Value("${app.cors.front-end-url}")
  private String allowedOrigins;

  @Override
  protected boolean shouldNotFilter(HttpServletRequest request) {
    String path = request.getServletPath();
    if (!"POST".equalsIgnoreCase(request.getMethod())) return true;
    return !path.equals("/api/v1/auth/refresh")
        && !path.equals("/api/v1/auth/logout")
        && !path.equals("/api/v1/auth/logout/all");
  }

  @Override
  protected void doFilterInternal(
      HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
      throws ServletException, IOException {
    Set<String> trustedOrigins =
        Stream.of(allowedOrigins.split(","))
            .map(String::trim)
            .map(CookieAuthOriginFilter::normalizeOrigin)
            .filter(origin -> !origin.isBlank())
            .collect(Collectors.toSet());
    String requestOrigin = normalizeOrigin(request.getHeader("Origin"));

    if (requestOrigin.isBlank() || !trustedOrigins.contains(requestOrigin)) {
      var error =
          ApiErrorDto.of(
              HttpStatus.FORBIDDEN,
              "UNTRUSTED_REQUEST_ORIGIN",
              "The request origin is not allowed.",
              request.getRequestURI());
      response.setStatus(HttpStatus.FORBIDDEN.value());
      response.setContentType("application/problem+json");
      response.setHeader("X-Request-Id", error.requestId());
      objectMapper.writeValue(response.getWriter(), error);
      return;
    }

    filterChain.doFilter(request, response);
  }

  private static String normalizeOrigin(String value) {
    if (value == null || value.isBlank() || "null".equalsIgnoreCase(value)) return "";
    try {
      URI uri = URI.create(value.trim());
      if (uri.getScheme() == null || uri.getHost() == null || uri.getRawUserInfo() != null) {
        return "";
      }
      if ((!"http".equalsIgnoreCase(uri.getScheme()) && !"https".equalsIgnoreCase(uri.getScheme()))
          || (uri.getRawPath() != null
              && !uri.getRawPath().isEmpty()
              && !"/".equals(uri.getRawPath()))
          || uri.getRawQuery() != null
          || uri.getRawFragment() != null) {
        return "";
      }
      int port = uri.getPort();
      boolean defaultPort =
          ("http".equalsIgnoreCase(uri.getScheme()) && port == 80)
              || ("https".equalsIgnoreCase(uri.getScheme()) && port == 443);
      return (uri.getScheme().toLowerCase(Locale.ROOT)
              + "://"
              + uri.getHost().toLowerCase(Locale.ROOT))
          + (port < 0 || defaultPort ? "" : ":" + port);
    } catch (IllegalArgumentException exception) {
      return "";
    }
  }
}
