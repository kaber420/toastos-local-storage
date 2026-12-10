// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 kaber420

package v1

import (
	"net/http"

	"github.com/IceWhaleTech/CasaOS-Common/model"
	"github.com/IceWhaleTech/CasaOS-Common/utils/common_err"
	"github.com/IceWhaleTech/CasaOS-LocalStorage/service"
	"github.com/labstack/echo/v4"
)

type inspectMountsPayload struct {
	Items []service.MountInspectItem `json:"items"`
}

// PostInspectMounts inspects one or more bind-mount host paths.
func PostInspectMounts(ctx echo.Context) error {
	var payload inspectMountsPayload
	if err := ctx.Bind(&payload); err != nil {
		return ctx.JSON(http.StatusBadRequest, model.Result{
			Success: common_err.CLIENT_ERROR,
			Message: err.Error(),
		})
	}
	results := service.InspectMounts(payload.Items)
	return ctx.JSON(http.StatusOK, model.Result{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data:    results,
	})
}

// PostPrepareMount creates a new app bind-mount path with target uid/gid ownership.
func PostPrepareMount(ctx echo.Context) error {
	var req service.MountPrepareRequest
	if err := ctx.Bind(&req); err != nil {
		return ctx.JSON(http.StatusBadRequest, model.Result{
			Success: common_err.CLIENT_ERROR,
			Message: err.Error(),
		})
	}
	res, err := service.PrepareMount(req)
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, model.Result{
			Success: common_err.CLIENT_ERROR,
			Message: err.Error(),
		})
	}
	return ctx.JSON(http.StatusOK, model.Result{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data:    res,
	})
}

// PostFixMountPermissions applies user-confirmed ownership correction on an existing path.
func PostFixMountPermissions(ctx echo.Context) error {
	var req service.MountFixRequest
	if err := ctx.Bind(&req); err != nil {
		return ctx.JSON(http.StatusBadRequest, model.Result{
			Success: common_err.CLIENT_ERROR,
			Message: err.Error(),
		})
	}
	res, err := service.FixMountPermissions(req)
	if err != nil {
		return ctx.JSON(http.StatusBadRequest, model.Result{
			Success: common_err.CLIENT_ERROR,
			Message: err.Error(),
		})
	}
	return ctx.JSON(http.StatusOK, model.Result{
		Success: common_err.SUCCESS,
		Message: common_err.GetMsg(common_err.SUCCESS),
		Data:    res,
	})
}
