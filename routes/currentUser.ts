/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import * as challengeUtils from '../lib/challengeUtils'
import { type Request, type Response } from 'express'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'

export function retrieveLoggedInUser () {
  return (req: Request, res: Response) => {
    let user
    let response: any
    const emptyUser = { id: undefined, email: undefined, lastLoginIp: undefined, profileImage: undefined }
    try {
      if (security.verify(req.cookies.token)) {
        user = security.authenticatedUsers.get(req.cookies.token)

        // Parse the fields parameter into an array, splitting by comma.
        // If not provided, both these variables will be undefined.
        const fieldsParam = req.query?.fields as string | undefined
        const requestedFields = fieldsParam ? fieldsParam.split(',').map(f => f.trim()) : []

        let baseUser: any = {}

        if (requestedFields.length > 0) {
          // Only fixed, non-sensitive fields can be selected.
          if (requestedFields.includes('id') && user?.data?.id !== undefined) {
            baseUser.id = user?.data?.id
          }
          if (requestedFields.includes('username') && user?.data?.username !== undefined) {
            baseUser.username = user?.data?.username
          }
          if (requestedFields.includes('email') && user?.data?.email !== undefined) {
            baseUser.email = user?.data?.email
          }
          if (requestedFields.includes('role') && user?.data?.role !== undefined) {
            baseUser.role = user?.data?.role
          }
          if (requestedFields.includes('deluxeToken') && user?.data?.deluxeToken !== undefined) {
            baseUser.deluxeToken = user?.data?.deluxeToken
          }
          if (requestedFields.includes('lastLoginIp') && user?.data?.lastLoginIp !== undefined) {
            baseUser.lastLoginIp = user?.data?.lastLoginIp
          }
          if (requestedFields.includes('profileImage') && user?.data?.profileImage !== undefined) {
            baseUser.profileImage = user?.data?.profileImage
          }
          if (requestedFields.includes('isActive') && user?.data?.isActive !== undefined) {
            baseUser.isActive = user?.data?.isActive
          }
        } else {
          // If no fields parameter, return standard fields (not password field)
          baseUser = {
            id: user?.data?.id,
            email: user?.data?.email,
            lastLoginIp: user?.data?.lastLoginIp,
            profileImage: user?.data?.profileImage
          }
        }

        response = { user: baseUser }
      } else {
        response = { user: emptyUser }
      }
    } catch (err) {
      response = { user: emptyUser }
    }
    challengeUtils.solveIf(challenges.passwordHashLeakChallenge, () => response?.user?.password)

    if (req.query.callback === undefined) {
      res.json(response)
    } else {
      challengeUtils.solveIf(challenges.emailLeakChallenge, () => { return true })
      res.json(response)
    }
  }
}
