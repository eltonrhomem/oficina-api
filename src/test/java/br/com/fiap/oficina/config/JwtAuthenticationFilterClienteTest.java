package br.com.fiap.oficina.config;

import br.com.fiap.oficina.infrastructure.repositories.UsuarioRepository;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import jakarta.servlet.FilterChain;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.util.ReflectionTestUtils;

import javax.crypto.SecretKey;
import java.util.Date;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

class JwtAuthenticationFilterClienteTest {

    private static final String SEGREDO =
            "M2RhIyaNLkUF4z3aldc7pJ43TBFb3V7ZEnT6Eex6b5A=";

    private JwtService jwtService;
    private UsuarioRepository usuarioRepository;
    private JwtAuthenticationFilter filtro;

    @BeforeEach
    void setUp() {
        jwtService = new JwtService();
        ReflectionTestUtils.setField(jwtService, "secret", SEGREDO);
        ReflectionTestUtils.setField(jwtService, "expiration", 3600000L);

        usuarioRepository = mock(UsuarioRepository.class);
        filtro = new JwtAuthenticationFilter(jwtService, usuarioRepository);
    }

    @AfterEach
    void limpar() {
        SecurityContextHolder.clearContext();
    }

    @Test
    @DisplayName("Token de cliente da Lambda autentica com ROLE_CLIENTE sem consultar usuarios")
    void tokenDeClienteAutenticaSemConsultarUsuarios() throws Exception {
        String token = tokenCliente(SEGREDO, "7", new Date(System.currentTimeMillis() + 60_000));

        Authentication auth = executar(token);

        assertThat(auth).isNotNull();
        assertThat(auth.getName()).isEqualTo("7");
        assertThat(auth.getAuthorities())
                .extracting(Object::toString)
                .containsExactly("ROLE_CLIENTE");
        verify(usuarioRepository, never()).findByEmail(org.mockito.ArgumentMatchers.anyString());
    }

    @Test
    @DisplayName("Token de cliente assinado com outro segredo não autentica")
    void tokenComAssinaturaInvalidaNaoAutentica() throws Exception {
        String outroSegredo = java.util.Base64.getEncoder().encodeToString(
                Keys.secretKeyFor(io.jsonwebtoken.SignatureAlgorithm.HS256).getEncoded());
        String token = tokenCliente(outroSegredo, "7", new Date(System.currentTimeMillis() + 60_000));

        assertThat(executar(token)).isNull();
    }

    @Test
    @DisplayName("Token de cliente expirado não autentica")
    void tokenExpiradoNaoAutentica() throws Exception {
        String token = tokenCliente(SEGREDO, "7", new Date(System.currentTimeMillis() - 60_000));

        assertThat(executar(token)).isNull();
    }

    private Authentication executar(String token) throws Exception {
        SecurityContextHolder.clearContext();
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("Authorization", "Bearer " + token);
        FilterChain chain = new MockFilterChain();

        filtro.doFilter(request, new MockHttpServletResponse(), chain);

        return SecurityContextHolder.getContext().getAuthentication();
    }

    private static String tokenCliente(String segredoBase64, String subject, Date expiracao) {
        SecretKey key = Keys.hmacShaKeyFor(Decoders.BASE64.decode(segredoBase64));
        return Jwts.builder()
                .subject(subject)
                .claim("perfil", "CLIENTE")
                .issuedAt(new Date())
                .expiration(expiracao)
                .signWith(key)
                .compact();
    }
}
