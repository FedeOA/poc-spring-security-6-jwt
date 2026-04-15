package com.github.sanchezih.pocjwt.controller;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/v1/admin")
public class AdminController {

	@GetMapping("/hola")
	public ResponseEntity<String> saludar() {
		return ResponseEntity.ok("Hola desde un endpoint ADMIN");
	}

}
