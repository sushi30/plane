# Copyright (c) 2023-present Plane Software, Inc. and contributors
# SPDX-License-Identifier: AGPL-3.0-only
# See the LICENSE file for details.

# Third party imports
from rest_framework.permissions import BasePermission
import time

# Module imports
from plane.license.models import Instance, InstanceAdmin


class InstanceAdminPermission(BasePermission):
    def has_permission(self, request, view):
        if request.user.is_anonymous:
            return False

        grant = request.session.get("oidc_admin_grant")
        if grant is not None:
            return (isinstance(grant, dict) and grant.get("user_id") == str(request.user.pk)
                    and type(grant.get("expires")) is int
                    and int(time.time()) < grant["expires"])
        instance = Instance.objects.first()
        return InstanceAdmin.objects.filter(role__gte=15, instance=instance, user=request.user).exists()
