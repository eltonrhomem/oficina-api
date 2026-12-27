package br.com.fiap.oficina.config;

import br.com.fiap.oficina.domain.usuario.Usuario;
import br.com.fiap.oficina.infrastructure.repositories.UsuarioRepository;
import io.jsonwebtoken.Claims;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.List;

@Component
public class JwtAuthenticationFilter
        extends OncePerRequestFilter {

    private static final String PERFIL_CLIENTE = "CLIENTE";

    private final JwtService jwtService;
    private final UsuarioRepository usuarioRepository;

    public JwtAuthenticationFilter(
            JwtService jwtService,
            UsuarioRepository usuarioRepository) {

        this.jwtService = jwtService;
        this.usuarioRepository = usuarioRepository;
    }

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain)
            throws ServletException, IOException {

        String authorization =
                request.getHeader("Authorization");

        if (authorization == null
                || !authorization.startsWith("Bearer ")) {

            filterChain.doFilter(request, response);
            return;
        }

        String token =
                authorization.substring(7);

        try {

            Claims claims =
                    jwtService.extrairClaimsValidas(token);

            String perfil =
                    claims.get("perfil", String.class);

            if (PERFIL_CLIENTE.equals(perfil)) {

                // Token emitido pela Lambda de autenticação por CPF.
                // subject = id do cliente; não há linha em "usuarios".
                autenticar(
                        request,
                        claims.getSubject(),
                        "ROLE_" + PERFIL_CLIENTE
                );

            } else if (SecurityContextHolder
                    .getContext()
                    .getAuthentication() == null) {

                // Token de usuário interno: subject = e-mail.
                String email = claims.getSubject();

                Usuario usuario =
                        usuarioRepository
                                .findByEmail(email)
                                .orElse(null);

                if (usuario != null
                        && Boolean.TRUE.equals(usuario.getAtivo())) {

                    autenticar(
                            request,
                            usuario.getEmail(),
                            "ROLE_" + usuario.getPerfil().name()
                    );
                }
            }

        } catch (Exception ignored) {

            SecurityContextHolder.clearContext();
        }

        filterChain.doFilter(request, response);
    }

    private void autenticar(
            HttpServletRequest request,
            String principal,
            String role) {

        UsernamePasswordAuthenticationToken authentication =
                new UsernamePasswordAuthenticationToken(
                        principal,
                        null,
                        List.of(new SimpleGrantedAuthority(role))
                );

        authentication.setDetails(
                new WebAuthenticationDetailsSource()
                        .buildDetails(request)
        );

        SecurityContextHolder
                .getContext()
                .setAuthentication(authentication);
    }
}
