package com.authentication.auth_app_backend.modules.role;

import com.authentication.auth_app_backend.modules.role.dto.RoleDto;
import com.authentication.auth_app_backend.modules.role.enums.RoleStatusEnum;
import io.swagger.v3.oas.annotations.tags.Tag;
import io.swagger.v3.oas.annotations.tags.Tags;
import java.util.UUID;
import lombok.AllArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
@Tags(@Tag(name = "V1 Role"))
@AllArgsConstructor
@CrossOrigin
@RequestMapping("/api/v1/role")
public class RoleController {

  private final RoleService roleService;

  /***  Register apis ***/
  @PostMapping(value = "/register")
  @PreAuthorize("hasAuthority('ROLE:WRITE')")
  public ResponseEntity<RoleDto> createRole(@RequestBody RoleDto role) {
    role.setId(UUID.randomUUID().toString());
    return ResponseEntity.status(HttpStatus.CREATED).body(roleService.createRole(role));
  }

  /***  Update apis ***/
  @PutMapping(value = "/update/{roleId}")
  @PreAuthorize("hasAuthority('ROLE:UPDATE')")
  public ResponseEntity<RoleDto> updateRole(
      @RequestBody RoleDto role, @PathVariable String roleId) {
    return ResponseEntity.ok(roleService.updateRole(role, roleId));
  }

  @PutMapping(value = "/update/status/{roleId}")
  @PreAuthorize("hasAuthority('ROLE:UPDATE')")
  public ResponseEntity<RoleDto> updateRoleStatus(
      @RequestBody RoleStatusEnum status, @PathVariable String roleId) {
    return ResponseEntity.ok(roleService.updateRoleStatusById(status, roleId));
  }

  /***  Delete apis ***/
  @DeleteMapping(value = "/delete/{roleId}")
  @PreAuthorize("hasAuthority('ROLE:DELETE')")
  public void deleteRole(@PathVariable String roleId) {
    roleService.deleteRole(roleId);
  }

  /***  Get apis  ***/
  @GetMapping(value = "/lookup/search/{roleId}")
  @PreAuthorize("hasAuthority('ROLE:READ')")
  public ResponseEntity<RoleDto> getRoleById(@PathVariable String roleId) {
    return ResponseEntity.ok(roleService.getRoleById(roleId));
  }

  @GetMapping(value = "/lookup/search/all")
  @PreAuthorize("hasAuthority('ROLE:READ')")
  public ResponseEntity<Iterable<RoleDto>> getAllRoles(@RequestParam String tenantId) {
    return ResponseEntity.ok(roleService.getAllRoles(tenantId));
  }
}
