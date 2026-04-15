package com.github.sanchezih.pocjwt.security;

import java.security.Key;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

import javax.crypto.SecretKey;

import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import com.github.sanchezih.pocjwt.entity.User;

import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.SignatureAlgorithm;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import lombok.RequiredArgsConstructor;

/**
 * Servicio encargado de generar y validar los tokens JWT utilizados para la
 * autenticacion de los usuarios.
 */
@RequiredArgsConstructor
@Service
public class JwtService {

	private final JwtProperties jwtProperties;

	/*----------------------------------------------------------------------------*/

	public String getToken(UserDetails user) {

		Map<String, Object> extraClaims = new HashMap<>();

		// Se agrega el rol al JWT
		extraClaims.put("role", ((User) user).getRole().name());
		extraClaims.put("firstname", ((User) user).getFirstname());
		extraClaims.put("lastname", ((User) user).getLastname());

		return getToken(extraClaims, user);
	}

	/**
	 * Genera un token JWT con datos adicionales (extra claims) para un usuario
	 * determinado.
	 * 
	 * @param extraClaims Mapa de claims adicionales a incluir en el token.
	 * @param user        El objeto UserDetails que contiene los detalles del
	 *                    usuario.
	 * @return El token JWT generado.
	 */
	private String getToken(Map<String, Object> extraClaims, UserDetails user) {

		extraClaims.put("type", "access");

		return Jwts.builder() //

				// Se agrega el type a mano porque desde la version 0.11.x. de jjwt no se agrega
				// mas
				.setHeaderParam("typ", "JWT")

				// Se agregan los claims extra al token
				.setClaims(extraClaims)

				// Se define el nombre de usuario como el sujeto del token
				.setSubject(user.getUsername())

				// Se establece la fecha de emision
				.setIssuedAt(new Date(System.currentTimeMillis()))

				// Se establece la fecha de expiracion (En este caso, 2 minutos)
				.setExpiration(new Date(System.currentTimeMillis() + 1000 * 60 * 2))

				// Se firma el token con la clave secreta usando el algoritmo HS256
				.signWith(getKey(), SignatureAlgorithm.HS256)

				// Se construye y se serializa el token
				.compact();
	}

	/**
	 * Obtiene la clave secreta utilizada para firmar el JWT.
	 * 
	 * @return La clave secreta en formato Key.
	 */
	private Key getKey() {
		byte[] keyBytes = Decoders.BASE64.decode(jwtProperties.getSecretKey());
		SecretKey key = Keys.hmacShaKeyFor(keyBytes); // Se crea la clave secreta para firmar el token
		return key;
	}

	/**
	 * Obtiene el nombre de usuario del token.
	 * 
	 * @param token El token JWT del cual se extrae el nombre de usuario.
	 * @return El nombre de usuario extraido del token.
	 */
	public String getUsernameFromToken(String token) {
		return getClaim(token, Claims::getSubject); // Extrae el nombre de usuario del token
	}

	/**
	 * Valida si el token es valido para un usuario determinado.
	 * 
	 * @param token       El token JWT a validar.
	 * @param userDetails Los detalles del usuario a comparar con el token.
	 * @return true si el token es valido, false si no lo es.
	 */
	public boolean isTokenValid(String token, UserDetails userDetails) {

		// Se obtiene el nombre de usuario del token
		final String username = getUsernameFromToken(token);

		// Se valida si el usuario y la fecha de expiracion coinciden
		return (username.equals(userDetails.getUsername()) && !isTokenExpired(token));
	}

	/**
	 * Extrae una reclamacion del token JWT.
	 * 
	 * @param token          El token JWT del cual se extrae el claim.
	 * @param claimsResolver La funcion que obtiene el valor del claim deseado.
	 * @param <T>            El tipo de claim.
	 * @return El valor del claim extraido.
	 */
	public <T> T getClaim(String token, Function<Claims, T> claimsResolver) {
		final Claims claims = getAllClaims(token); // Se obtienen todos los claims del token
		return claimsResolver.apply(claims); // Se aplica la funcion para obtener el claim deseado
	}

	/**
	 * Verifica si el token ha expirado.
	 * 
	 * @param token El token JWT a verificar.
	 * @return true si el token ha expirado, false si no.
	 */
	private boolean isTokenExpired(String token) {
		return getExpiration(token).before(new Date()); // Compara la fecha de expiracion del token con la fecha actual
	}

	/**
	 * Obtiene la fecha de expiracion del token JWT.
	 * 
	 * @param token El token JWT del cual se extrae la fecha de expiracion.
	 * @return La fecha de expiracion del token.
	 */
	private Date getExpiration(String token) {
		return getClaim(token, Claims::getExpiration); // Se obtiene la fecha de expiracion del token
	}

	/**
	 * Obtiene todos los claims del token JWT.
	 * 
	 * @param token El token JWT del cual se extraen los claims.
	 * @return Un objeto Claims que contiene todos los claims del token.
	 */
	private Claims getAllClaims(String token) {
		return Jwts.parserBuilder() //
				.setSigningKey(getKey()) // Se establece la clave para verificar la firma del token
				.build() //
				.parseClaimsJws(token) // Se parsea el token y se obtiene el cuerpo con los claims
				.getBody();
	}

	/**
	 * 
	 * @param user
	 * @return
	 */
	public String getRefreshToken(UserDetails user) {
		return Jwts.builder() //
				.setHeaderParam("typ", "JWT") //
				.setSubject(user.getUsername()) //
				.setIssuedAt(new Date(System.currentTimeMillis())) //
				.setExpiration(new Date(System.currentTimeMillis() + 1000L * 60 * 60 * 24 * 7)) // 7 dias
				.claim("type", "refresh") //
				.signWith(getKey(), SignatureAlgorithm.HS256) //
				.compact();
	}

	/**
	 * 
	 * @param token
	 * @return
	 */
	public String getTokenType(String token) {
		return getClaim(token, claims -> claims.get("type", String.class));
	}

}
